# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import re
import urllib.parse

import pockd_phone as phone

PAYMENT_STOP_KEYWORDS = (
    "complete booking",
    "confirm payment",
    "pay now",
    "book now",
    "reserve now",
    "credit card",
    "card number",
    "cvv",
    "cvc",
    "checkout",
    "place order",
    "оплатить",
    "подтвердить оплату",
    "забронировать",
    "今すぐ支払う",
    "予約を確定",
)

PRICE_RE = re.compile(r"(?:[$€£¥₽]|USD|EUR|JPY|GBP)\s*([0-9][0-9,\.]{0,12})|([0-9][0-9,\.]{0,12})\s*(?:USD|EUR|JPY|GBP|¥|€|\$)", re.IGNORECASE)
RATING_RE = re.compile(r"\b([0-9]\.[0-9])\b")
DISTANCE_RE = re.compile(r"\b([0-9]+(?:\.[0-9]+)?\s*(?:km|m|mi|ft))\b", re.IGNORECASE)


def _node_labels(screen_doc):
    if not isinstance(screen_doc, dict):
        return []
    nodes = screen_doc.get("nodes", [])
    out = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        text = str(node.get("text", "")).strip()
        desc = str(node.get("desc", "")).strip()
        label = text if text else desc
        if label:
            out.append((node, label))
    return out


def is_payment_or_booking_screen(screen_doc):
    for _, label in _node_labels(screen_doc):
        low = label.lower()
        if any(kw in low for kw in PAYMENT_STOP_KEYWORDS):
            return True
    return False


def _extract_price(text):
    match = PRICE_RE.search(text)
    if not match:
        return None
    raw = match.group(1) or match.group(2)
    if not raw:
        return None
    cleaned = raw.replace(",", "")
    try:
        return float(cleaned)
    except ValueError:
        return None


def _extract_rating(text, max_val=10.0):
    for match in RATING_RE.finditer(text):
        try:
            val = float(match.group(1))
        except ValueError:
            continue
        if 0.0 < val <= max_val:
            return val
    return None


def maps_search(query, near_location=False, precision="coarse", socket_override=None, timeout=60):
    lat = 0.0
    lon = 0.0
    loc_data = None
    if near_location:
        loc_resp = phone.send(
            "location.get",
            socket_override=socket_override,
            timeout=timeout,
            wait=True,
            precision=precision,
        )
        if not loc_resp.get("ok"):
            return loc_resp
        loc_data = loc_resp.get("data", {})
        lat = float(loc_data.get("latitude", 0.0))
        lon = float(loc_data.get("longitude", 0.0))
    encoded = urllib.parse.quote_plus(str(query).strip())
    uri = "geo:%.4f,%.4f?q=%s" % (lat, lon, encoded) if near_location else "geo:0,0?q=%s" % encoded
    intent_resp = phone.send(
        "intent.open",
        socket_override=socket_override,
        timeout=timeout,
        wait=True,
        action="geo",
        uri=uri,
    )
    return {
        "ok": bool(intent_resp.get("ok")),
        "status": intent_resp.get("status"),
        "uri": uri,
        "location": loc_data,
        "intent": intent_resp,
    }


def maps_extract_places(screen_doc, min_rating=0.0, open_only=False, max_results=10):
    places = []
    for node, label in _node_labels(screen_doc):
        rating = _extract_rating(label, max_val=5.0)
        dist_m = DISTANCE_RE.search(label)
        low = label.lower()
        is_open = ("open" in low and "closed" not in low) or "открыто" in low or "営業中" in low
        if rating is None and not dist_m:
            continue
        if rating is not None and rating < float(min_rating):
            continue
        if open_only and not is_open:
            continue
        name = label.split("\n", 1)[0].split("·", 1)[0].strip()
        places.append(
            {
                "node_id": node.get("id", ""),
                "name": name,
                "rating": rating,
                "distance": dist_m.group(1) if dist_m else "",
                "open_now": is_open,
            }
        )
        if len(places) >= int(max_results):
            break
    places.sort(key=lambda item: (item["rating"] is not None, item["rating"] or 0.0), reverse=True)
    return places


def booking_filter_listings(
    screen_doc,
    max_price=None,
    min_rating=None,
    free_cancellation_only=False,
    max_results=10,
):
    if is_payment_or_booking_screen(screen_doc):
        return {
            "ok": False,
            "code": "E_PAYMENT_HARD_STOP",
            "error": "payment or booking confirmation screen detected; owner must take over",
            "listings": [],
        }
    listings = []
    for node, label in _node_labels(screen_doc):
        price = _extract_price(label)
        rating = _extract_rating(label, max_val=10.0)
        low = label.lower()
        free_cancel = "free cancellation" in low or "бесплатная отмена" in low or "キャンセル無料" in low
        genius = "genius" in low
        if price is None and rating is None:
            continue
        if max_price is not None and price is not None and price > float(max_price):
            continue
        if min_rating is not None and rating is not None and rating < float(min_rating):
            continue
        if free_cancellation_only and not free_cancel:
            continue
        title = label.split("\n", 1)[0].split("·", 1)[0].strip()
        listings.append(
            {
                "node_id": node.get("id", ""),
                "name": title,
                "price": price,
                "rating": rating,
                "free_cancellation": free_cancel,
                "genius": genius,
            }
        )
        if len(listings) >= int(max_results):
            break
    listings.sort(
        key=lambda item: (
            item["price"] is None,
            item["price"] if item["price"] is not None else 1e12,
            -(item["rating"] or 0.0),
        )
    )
    return {"ok": True, "hard_stop_before_payment": True, "listings": listings}


def booking_search_and_compare(
    destination,
    max_price=None,
    min_rating=None,
    free_cancellation_only=False,
    socket_override=None,
    timeout=60,
):
    opened = phone.open_app("com.booking", socket_override=socket_override, timeout=timeout)
    if not opened.get("ok"):
        return opened
    snap = phone.ui_tree(package="com.booking", max_nodes=180, socket_override=socket_override, timeout=timeout)
    if not snap.get("ok"):
        return snap
    screen_doc = snap.get("data", {})
    if is_payment_or_booking_screen(screen_doc):
        return {
            "ok": False,
            "code": "E_PAYMENT_HARD_STOP",
            "error": "booking payment or confirmation screen detected; refusing to continue",
        }
    filtered = booking_filter_listings(
        screen_doc,
        max_price=max_price,
        min_rating=min_rating,
        free_cancellation_only=free_cancellation_only,
    )
    filtered["destination"] = destination
    filtered["window_generation"] = screen_doc.get("window_generation")
    return filtered
