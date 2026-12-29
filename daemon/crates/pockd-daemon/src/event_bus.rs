// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const MAX_EVENT_QUEUE: usize = 512;

pub struct Subscriber {
    id: u64,
    queue: Mutex<VecDeque<String>>,
    dropped: AtomicU64,
    wake_read: i32,
    wake_write: i32,
}

impl Subscriber {
    fn new(id: u64) -> Option<Self> {
        let mut fds = [-1i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return None;
        }
        for fd in fds {
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                let fl = libc::fcntl(fd, libc::F_GETFL, 0);
                if fl >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
            }
        }
        Some(Self {
            id,
            queue: Mutex::new(VecDeque::new()),
            dropped: AtomicU64::new(0),
            wake_read: fds[0],
            wake_write: fds[1],
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn wake_fd(&self) -> i32 {
        self.wake_read
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn push(&self, event: String) {
        let mut q = self.queue.lock().unwrap();
        if q.len() >= MAX_EVENT_QUEUE {
            q.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        q.push_back(event);
        drop(q);
        let b = [1u8; 1];
        unsafe {
            libc::write(self.wake_write, b.as_ptr() as *const libc::c_void, 1);
        }
    }

    pub fn wake(&self) {
        let b = [1u8; 1];
        unsafe {
            libc::write(self.wake_write, b.as_ptr() as *const libc::c_void, 1);
        }
    }

    pub fn drain_wake_pipe(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe {
                libc::read(
                    self.wake_read,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
        }
    }

    pub fn pop_all(&self) -> Vec<String> {
        let mut q = self.queue.lock().unwrap();
        q.drain(..).collect()
    }
}

impl Drop for Subscriber {
    fn drop(&mut self) {
        unsafe {
            if self.wake_read >= 0 {
                libc::close(self.wake_read);
            }
            if self.wake_write >= 0 {
                libc::close(self.wake_write);
            }
        }
    }
}

pub struct EventBus {
    next_id: AtomicU64,
    subscribers: Mutex<BTreeMap<u64, Arc<Subscriber>>>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            subscribers: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn subscribe(&self) -> Option<Arc<Subscriber>> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let sub = Arc::new(Subscriber::new(id)?);
        self.subscribers
            .lock()
            .unwrap()
            .insert(id, Arc::clone(&sub));
        Some(sub)
    }

    pub fn unsubscribe(&self, id: u64) {
        self.subscribers.lock().unwrap().remove(&id);
    }

    pub fn subscriber_count(&self) -> usize {
        self.subscribers.lock().unwrap().len()
    }

    pub fn publish(&self, event: &str) -> usize {
        let subs: Vec<Arc<Subscriber>> =
            self.subscribers.lock().unwrap().values().cloned().collect();
        let count = subs.len();
        for sub in subs {
            sub.push(event.to_string());
        }
        count
    }

    pub fn wake_all(&self) {
        let subs: Vec<Arc<Subscriber>> =
            self.subscribers.lock().unwrap().values().cloned().collect();
        for sub in subs {
            sub.wake();
        }
    }
}
