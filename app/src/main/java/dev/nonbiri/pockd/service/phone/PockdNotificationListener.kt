// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service.phone

import android.app.Notification
import android.app.PendingIntent
import android.app.RemoteInput
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.app.NotificationCompat
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

data class ChatMessageEntry(
    val sender: String,
    val text: String,
    val timestampMs: Long,
)

data class NotificationRecord(
    val key: String,
    val packageName: String,
    val conversationId: String,
    val title: String,
    val text: String,
    val timestampMs: Long,
    val isMessaging: Boolean,
    val hasRemoteInput: Boolean,
    val messages: List<ChatMessageEntry> = emptyList(),
    val hasImmutableShortcut: Boolean = false,
)

class NotificationSnapshotStore(private val maxEntries: Int = 200) {
    private val lock = Any()
    private val entries = LinkedHashMap<String, NotificationRecord>()

    fun upsert(record: NotificationRecord): Boolean {
        if (record.packageName.isEmpty() || PhonePolicy.isTier4Forbidden(record.packageName)) {
            return false
        }
        val cleanConv = sanitizeConversationId(record.conversationId.ifEmpty { record.key })
        val cleanMessages = record.messages.takeLast(MAX_MESSAGES_PER_THREAD).map { msg ->
            ChatMessageEntry(
                sender = PhonePolicy.sanitizeDisplay(msg.sender, 80, false),
                text = PhonePolicy.sanitizeDisplay(msg.text, 1000, true),
                timestampMs = msg.timestampMs,
            )
        }
        val clean = record.copy(
            conversationId = cleanConv,
            title = PhonePolicy.sanitizeDisplay(record.title, 120, false),
            text = PhonePolicy.sanitizeDisplay(record.text, 1000, true),
            messages = cleanMessages,
        )
        synchronized(lock) {
            entries.remove(clean.key)
            entries[clean.key] = clean
            while (entries.size > maxEntries) {
                val oldest = entries.keys.firstOrNull() ?: break
                entries.remove(oldest)
            }
        }
        return true
    }

    fun remove(key: String) {
        synchronized(lock) {
            entries.remove(key)
        }
    }

    fun clear() {
        synchronized(lock) {
            entries.clear()
        }
    }

    fun listNotifications(
        allowedPackages: Set<String>,
        filterPackage: String?,
        limit: Int,
    ): List<NotificationRecord> {
        if (allowedPackages.isEmpty()) {
            return emptyList()
        }
        val clamped = limit.coerceIn(1, 50)
        synchronized(lock) {
            return entries.values
                .asSequence()
                .filter { rec ->
                    allowedPackages.contains(rec.packageName) &&
                        !PhonePolicy.isTier4Forbidden(rec.packageName) &&
                        (filterPackage.isNullOrEmpty() || rec.packageName == filterPackage)
                }
                .sortedByDescending { it.timestampMs }
                .take(clamped)
                .toList()
        }
    }

    fun listChatThreads(
        allowedPackages: Set<String>,
        filterPackage: String?,
        limit: Int,
    ): List<NotificationRecord> {
        if (allowedPackages.isEmpty()) {
            return emptyList()
        }
        val clamped = limit.coerceIn(1, 50)
        synchronized(lock) {
            val byThread = LinkedHashMap<String, NotificationRecord>()
            entries.values
                .asSequence()
                .filter { rec ->
                    (rec.isMessaging || rec.hasRemoteInput) &&
                        allowedPackages.contains(rec.packageName) &&
                        !PhonePolicy.isTier4Forbidden(rec.packageName) &&
                        (filterPackage.isNullOrEmpty() || rec.packageName == filterPackage)
                }
                .sortedByDescending { it.timestampMs }
                .forEach { rec ->
                    val id = "${rec.packageName}\u0000${rec.conversationId}"
                    if (!byThread.containsKey(id)) {
                        byThread[id] = rec
                    }
                }
            return byThread.values.take(clamped)
        }
    }

    fun readChatThread(
        allowedPackages: Set<String>,
        packageName: String,
        conversationId: String,
        limit: Int,
    ): NotificationRecord? {
        if (!allowedPackages.contains(packageName) || PhonePolicy.isTier4Forbidden(packageName)) {
            return null
        }
        val clamped = limit.coerceIn(1, 50)
        synchronized(lock) {
            val match = entries.values
                .asSequence()
                .filter { it.packageName == packageName && it.conversationId == conversationId }
                .maxByOrNull { it.timestampMs }
                ?: return null
            val msgs = if (match.messages.isNotEmpty()) {
                match.messages.takeLast(clamped)
            } else if (match.text.isNotEmpty()) {
                listOf(
                    ChatMessageEntry(
                        sender = match.title.ifEmpty { packageName },
                        text = match.text,
                        timestampMs = match.timestampMs,
                    ),
                )
            } else {
                emptyList()
            }
            return match.copy(messages = msgs)
        }
    }

    companion object {
        private const val MAX_MESSAGES_PER_THREAD = 30

        fun sanitizeConversationId(raw: String): String {
            val cleaned = PhonePolicy.sanitizeDisplay(raw, 128, false).trim()
            return cleaned.ifEmpty { "default" }
        }

        fun deriveConversationId(shortcutId: String?, sbnKey: String): Pair<String, Boolean> {
            val cleanShortcut = PhonePolicy.sanitizeDisplay(shortcutId.orEmpty(), 128, false).trim()
            if (cleanShortcut.isNotEmpty()) {
                return cleanShortcut to true
            }
            val cleanKey = PhonePolicy.sanitizeDisplay(sbnKey, 256, false).trim()
            if (cleanKey.isNotEmpty() && cleanKey.length <= 128) {
                return cleanKey to false
            }
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(sbnKey.toByteArray(Charsets.UTF_8))
            val hex = buildString(36) {
                append("sbn:")
                for (i in 0 until 16) {
                    val v = digest[i].toInt() and 0xFF
                    append("0123456789abcdef"[v ushr 4])
                    append("0123456789abcdef"[v and 0x0F])
                }
            }
            return hex to false
        }

        fun validateReplyTarget(
            hasImmutableShortcut: Boolean,
            requireImmutableShortcut: Boolean,
        ): String? {
            if (requireImmutableShortcut && !hasImmutableShortcut) {
                return "E_IMMUTABLE_THREAD_REQUIRED"
            }
            return null
        }
    }
}

private data class ReplyTarget(
    val pendingIntent: PendingIntent,
    val remoteInput: RemoteInput,
    val key: String,
    val hasImmutableShortcut: Boolean,
)

class PockdNotificationListener : NotificationListenerService() {
    override fun onListenerConnected() {
        super.onListenerConnected()
        connected.set(true)
        clearAll()
        val active = runCatching { activeNotifications }.getOrNull() ?: return
        for (sbn in active) {
            ingestNotification(sbn)
        }
    }

    override fun onListenerDisconnected() {
        super.onListenerDisconnected()
        connected.set(false)
        clearAll()
    }

    override fun onDestroy() {
        super.onDestroy()
        connected.set(false)
        clearAll()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn != null) {
            ingestNotification(sbn)
        }
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        if (sbn == null) {
            return
        }
        store.remove(sbn.key)
        replyTargets.entries.removeIf { it.value.key == sbn.key }
    }

    private fun ingestNotification(sbn: StatusBarNotification) {
        val pkg = sbn.packageName.orEmpty()
        if (pkg.isEmpty() || pkg == packageName || PhonePolicy.isTier4Forbidden(pkg)) {
            return
        }
        val notification = sbn.notification ?: return
        val extras = notification.extras ?: Bundle.EMPTY
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString().orEmpty()
        val baseText = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val bodyText = bigText.ifEmpty { baseText }
        val convTitle = extras.getCharSequence(Notification.EXTRA_CONVERSATION_TITLE)?.toString().orEmpty()
        val (convId, hasImmutableShortcut) = NotificationSnapshotStore.deriveConversationId(
            shortcutId = notification.shortcutId,
            sbnKey = sbn.key.orEmpty(),
        )

        val messagingStyle = runCatching {
            NotificationCompat.MessagingStyle.extractMessagingStyleFromNotification(notification)
        }.getOrNull()
        val extractedMessages = messagingStyle?.messages?.map { msg ->
            ChatMessageEntry(
                sender = msg.person?.name?.toString().orEmpty().ifEmpty { title },
                text = msg.text?.toString().orEmpty(),
                timestampMs = msg.timestamp,
            )
        }.orEmpty()

        val replyAction = findReplyTarget(notification, sbn.key, hasImmutableShortcut)
        val hasRemoteInput = replyAction != null
        val isMessaging = messagingStyle != null ||
            notification.category == Notification.CATEGORY_MESSAGE ||
            hasRemoteInput

        val record = NotificationRecord(
            key = sbn.key,
            packageName = pkg,
            conversationId = convId,
            title = convTitle.ifEmpty { title },
            text = bodyText,
            timestampMs = sbn.postTime,
            isMessaging = isMessaging,
            hasRemoteInput = hasRemoteInput,
            messages = extractedMessages,
            hasImmutableShortcut = hasImmutableShortcut,
        )
        if (store.upsert(record)) {
            val mapKey = "$pkg\u0000${record.conversationId}"
            if (replyAction != null) {
                replyTargets[mapKey] = replyAction
            } else {
                replyTargets.remove(mapKey)
            }
        }
    }

    private fun findReplyTarget(
        notification: Notification,
        sbnKey: String,
        hasImmutableShortcut: Boolean,
    ): ReplyTarget? {
        val actions = notification.actions ?: return null
        for (action in actions) {
            val pending = action.actionIntent ?: continue
            val inputs = action.remoteInputs ?: continue
            val firstInput = inputs.firstOrNull { !it.resultKey.isNullOrEmpty() } ?: continue
            return ReplyTarget(
                pendingIntent = pending,
                remoteInput = firstInput,
                key = sbnKey,
                hasImmutableShortcut = hasImmutableShortcut,
            )
        }
        return null
    }

    companion object {
        val store: NotificationSnapshotStore = NotificationSnapshotStore()
        private val connected = AtomicBoolean(false)
        private val replyTargets = ConcurrentHashMap<String, ReplyTarget>()

        fun isConnected(): Boolean = connected.get()

        fun isEnabledInSettings(context: Context): Boolean {
            val flat = Settings.Secure.getString(
                context.contentResolver,
                "enabled_notification_listeners",
            ).orEmpty()
            val expected = ComponentName(context, PockdNotificationListener::class.java).flattenToString()
            return flat.split(':').any { it.equals(expected, ignoreCase = true) }
        }

        fun clearAll() {
            store.clear()
            replyTargets.clear()
        }

        fun sendRemoteInputReply(
            context: Context,
            packageName: String,
            conversationId: String,
            text: String,
            requireImmutableShortcut: Boolean = false,
        ): Result<Unit> {
            if (!connected.get()) {
                return Result.failure(IllegalStateException("E_LISTENER_DISABLED"))
            }
            if (PhonePolicy.isTier4Forbidden(packageName)) {
                return Result.failure(SecurityException("E_TIER4_FORBIDDEN"))
            }
            val mapKey = "$packageName\u0000$conversationId"
            val target = replyTargets[mapKey]
                ?: return Result.failure(IllegalStateException("E_NO_REPLY_TARGET"))
            NotificationSnapshotStore.validateReplyTarget(
                hasImmutableShortcut = target.hasImmutableShortcut,
                requireImmutableShortcut = requireImmutableShortcut,
            )?.let { code ->
                return Result.failure(SecurityException(code))
            }
            return runCatching {
                val fillIn = Intent()
                val bundle = Bundle().apply {
                    putCharSequence(target.remoteInput.resultKey, text)
                }
                RemoteInput.addResultsToIntent(arrayOf(target.remoteInput), fillIn, bundle)
                target.pendingIntent.send(context, 0, fillIn)
            }
        }
    }
}
