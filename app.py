import hmac
import base64
import hashlib
import json
import time
import os
import requests
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app, resources={
    r"/init-payment": {"origins": "https://hotelsprototype.pythonanywhere.com"},
    r"/verify-now": {"origins": "https://hotelsprototype.pythonanywhere.com"},
    r"/transfer-details": {"origins": "https://hotelsprototype.pythonanywhere.com"},
    r"/verify-by-ref": {"origins": "https://hotelsprototype.pythonanywhere.com"},
})

FLW_SECRET_KEY = os.environ.get("FLUTTERWAVE_SECRET_KEY")
FLW_SECRET_HASH = os.environ.get("FLUTTERWAVE_SECRET_HASH")
FLW_BASE_URL = "https://api.flutterwave.com/v3"

PMS_WEBHOOK_URL = os.environ.get("PMS_WEBHOOK_URL")
PMS_WEBHOOK_SECRET = os.environ.get("PMS_WEBHOOK_SECRET")


def pms_base_url():
    """https://yoursite.com/webhooks/flutterwave  ->  https://yoursite.com"""
    return (PMS_WEBHOOK_URL or "").rsplit("/webhooks/", 1)[0]


def forward_result(v_data):
    """Send a final Flutterwave result to the PMS. Returns the event or None."""
    status = v_data.get("status")
    if status == "successful" and v_data.get("currency") == "NGN":
        event = "successful"
    elif status in ("cancelled", "failed"):
        event = status
    else:
        print(f"[VERIFY] status={status!r} - no action taken", flush=True)
        return None

    try:
        fwd_response = requests.post(
            PMS_WEBHOOK_URL,
            json={
                "tx_ref": v_data.get("tx_ref"),
                "transaction_id": v_data.get("id"),
                "amount": v_data.get("amount"),
                "currency": v_data.get("currency"),
                "event": event,
            },
            headers={"X-Relay-Secret": PMS_WEBHOOK_SECRET},
            timeout=15,
        )
        print(f"[FORWARD] sent to PMS, status_code={fwd_response.status_code}, body={fwd_response.text}", flush=True)
    except Exception as e:
        print(f"[FORWARD ERROR] {type(e).__name__}: {e}", flush=True)

    return event


def verify_and_forward(transaction_id):
    """Verify a transaction with Flutterwave directly, and forward the
    genuine result to PythonAnywhere. Only the relay (holding the secret
    key) can report the outcome - the browser never gets to claim it."""
    headers = {"Authorization": f"Bearer {FLW_SECRET_KEY}"}
    response = requests.get(f"{FLW_BASE_URL}/transactions/{transaction_id}/verify", headers=headers)
    verification = response.json()
    v_data = verification.get("data", {}) or {}

    print(f"[VERIFY] transaction_id={transaction_id} flutterwave_status={v_data.get('status')}", flush=True)

    if verification.get("status") == "success":
        forward_result(v_data)

    return v_data


@app.route("/init-payment", methods=["POST"])
def init_payment():
    """Called directly by the guest's browser. Starts a Flutterwave
    transaction and returns the checkout link."""
    data = request.get_json()

    headers = {"Authorization": f"Bearer {FLW_SECRET_KEY}"}
    payload = {
        "tx_ref": data["tx_ref"],
        "amount": str(data["amount"]),
        "currency": "NGN",
        "redirect_url": data["redirect_url"],
        "customer": {"email": data["email"]},
    }

    response = requests.post(f"{FLW_BASE_URL}/payments", json=payload, headers=headers)
    result = response.json()

    if result.get("status") != "success":
        return jsonify({"success": False, "error": result.get("message")}), 400

    return jsonify({"success": True, "link": result["data"]["link"]})


@app.route("/verify-now", methods=["POST"])
def verify_now():
    """Called by the guest's browser right after returning from checkout,
    to get an immediate answer instead of waiting on the webhook alone."""
    data = request.get_json()
    transaction_id = data.get("transaction_id")
    if not transaction_id:
        return jsonify({"success": False, "error": "transaction_id required"}), 400

    v_data = verify_and_forward(transaction_id)
    return jsonify({"success": True, "status": v_data.get("status"), "tx_ref": v_data.get("tx_ref")})


def verify_ticket(ticket):
    """Return the ticket's data if the signature is valid and it hasn't expired."""
    try:
        if not PMS_WEBHOOK_SECRET:
            return None
        body_b64, sig = str(ticket).split(".")
        expected = hmac.new(
            PMS_WEBHOOK_SECRET.encode(), ("ticket:" + body_b64).encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(base64.urlsafe_b64decode(body_b64 + "=" * (-len(body_b64) % 4)))
        if data.get("exp", 0) < time.time():
            return None
        return data
    except Exception:
        return None


@app.route("/transfer-details", methods=["POST"])
def transfer_details():
    """Browser sends a ticket signed by our PMS. The amount comes from the ticket."""
    body = request.get_json(silent=True) or {}
    ticket = verify_ticket(body.get("ticket", ""))
    if ticket is None:
        return jsonify({"success": False, "error": "Invalid or expired ticket"}), 401

    payload = {
        "tx_ref": ticket["tx_ref"],
        "amount": str(ticket["amount"]),
        "currency": "NGN",
        "email": ticket["email"],
        "fullname": ticket.get("name") or "Hotel Guest",
        "is_permanent": False,
    }

    try:
        response = requests.post(
            f"{FLW_BASE_URL}/charges?type=bank_transfer",
            json=payload,
            headers={"Authorization": f"Bearer {FLW_SECRET_KEY}"},
            timeout=25,
        )
        result = response.json()
    except Exception as e:
        print(f"[TRANSFER] error {type(e).__name__}: {e}", flush=True)
        return jsonify({"success": False, "error": "Could not reach the payment provider"}), 502

    print(f"[TRANSFER] tx_ref={ticket['tx_ref']} status={result.get('status')} message={result.get('message')}", flush=True)

    auth = (result.get("meta") or {}).get("authorization") or {}
    if result.get("status") != "success" or not auth.get("transfer_account"):
        return jsonify({"success": False, "error": result.get("message") or "Transfer details unavailable"}), 400

    details = {
        "success": True,
        "account_number": auth.get("transfer_account"),
        "bank": auth.get("transfer_bank"),
        "amount": auth.get("transfer_amount", ticket["amount"]),
        "expires_at": auth.get("account_expiration"),
        "reference": auth.get("transfer_reference"),
    }

    # Store the details on the PMS so the resume page can show them later.
    # If this fails the guest still gets their details; only resume is affected.
    try:
        store = requests.post(
            pms_base_url() + "/webhooks/transfer-details",
            json={
                "tx_ref": ticket["tx_ref"],
                "bank": details["bank"],
                "account_number": details["account_number"],
                "amount": details["amount"],
            },
            headers={"X-Relay-Secret": PMS_WEBHOOK_SECRET},
            timeout=8,
        )
        print(f"[STORE DETAILS] url={pms_base_url()} status={store.status_code} body={store.text[:200]}", flush=True)
    except Exception as e:
        print(f"[STORE DETAILS ERROR] {type(e).__name__}: {e}", flush=True)

    return jsonify(details)


@app.route("/verify-by-ref", methods=["POST"])
def verify_by_ref():
    """The 'I've completed my payment' button. The PMS-signed ticket tells us
    which reference to check; Flutterwave tells us the truth."""
    body = request.get_json(silent=True) or {}
    ticket = verify_ticket(body.get("ticket", ""))
    if ticket is None:
        return jsonify({"success": False, "error": "Invalid or expired ticket"}), 401

    try:
        resp = requests.get(
            f"{FLW_BASE_URL}/transactions/verify_by_reference",
            params={"tx_ref": ticket["tx_ref"]},
            headers={"Authorization": f"Bearer {FLW_SECRET_KEY}"},
            timeout=20,
        )
        result = resp.json()
    except Exception as e:
        print(f"[VERIFY-REF] error {type(e).__name__}: {e}", flush=True)
        return jsonify({"success": False, "error": "Could not reach the payment provider"}), 502

    v_data = result.get("data") or {}
    print(f"[VERIFY-REF] tx_ref={ticket['tx_ref']} api_status={result.get('status')} flw_status={v_data.get('status')}", flush=True)

    # "No transaction found" comes back as status=error: simply not paid yet.
    if result.get("status") != "success" or v_data.get("tx_ref") != ticket["tx_ref"]:
        return jsonify({"success": True, "status": "pending"})

    forward_result(v_data)   # the PMS marks the booking paid before we reply
    return jsonify({"success": True, "status": v_data.get("status")})


@public_bp.route("/webhooks/flutterwave", methods=["POST"])
@csrf.exempt
def flutterwave_webhook():
    """Accept payment events from our trusted relay."""

    incoming_secret = request.headers.get("X-Relay-Secret", "")
    expected_secret = os.environ.get("PMS_WEBHOOK_SECRET", "")

    if not incoming_secret or not expected_secret or incoming_secret != expected_secret:
        return jsonify({"error": "Invalid signature"}), 401

    data = request.get_json(silent=True) or {}
    tx_ref = data.get("tx_ref")
    event = data.get("event")

    if not tx_ref or not event:
        return jsonify({"error": "Missing transaction reference or event"}), 400

    booking = Booking.query.filter_by(pending_tx_ref=tx_ref).first()
    if booking is None:
        print(f"[UNMATCHED PAYMENT] tx_ref={tx_ref} event={event}", flush=True)
        return jsonify({"status": "booking_not_found"}), 200

    if event == "successful" and booking.status == "paid":
        return jsonify({"status": "already_processed"}), 200

    if event == "successful":

        try:
            paid_amount = float(data.get("amount"))
        except (TypeError, ValueError):
            paid_amount = None
        shown = f"₦{paid_amount:,.2f}" if paid_amount is not None else "an unknown amount"

        # Money arrived, but the booking can no longer accept it
        # (expired, cancelled by the manager, etc.).
        if booking.status != "booked":
            flag_attention(
                booking,
                f"{shown} received after the booking was "
                f"{booking.status.replace('_', ' ')}. Refund the guest or re-book them."
            )
            return jsonify({"status": "flagged_late_payment"}), 200

        if paid_amount is None:
            flag_attention(booking, "A payment arrived with an unreadable amount. Check Flutterwave.")
            return jsonify({"error": "Invalid payment amount"}), 400

        system_user = User.query.filter_by(username="system-flutterwave").first()
        if system_user is None:
            return jsonify({"error": "Flutterwave system user not configured"}), 500

        nights_count = (booking.check_out_date - booking.check_in_date).days
        first_night = booking.nights[0] if booking.nights else None
        priced_room = Room.query.get(first_night.room_id) if first_night else None

        if priced_room is None or nights_count <= 0:
            flag_attention(booking, f"{shown} received but the booking price can't be worked out.")
            return jsonify({"error": "Cannot verify booking price"}), 500

        expected_amount = float(priced_room.price_per_night) * nights_count

        if paid_amount + 0.01 < expected_amount:
            print(f"[AMOUNT MISMATCH] booking={booking.id} tx_ref={tx_ref} "
                  f"paid={paid_amount} expected={expected_amount}", flush=True)
            flag_attention(
                booking,
                f"Underpaid: received {shown}, expected ₦{expected_amount:,.2f}. "
                "Booking is still unpaid."
            )
            return jsonify({"status": "amount_mismatch",
                            "paid": paid_amount, "expected": expected_amount}), 200

        try:
            mark_paid(
                booking_id=booking.id,
                confirmed_by_id=system_user.id,
                amount=paid_amount,
                payment_method="transfer",
            )
        except PaymentError as e:
            db.session.rollback()
            db.session.refresh(booking)
            if booking.status == "paid":          # two webhooks raced; nothing is wrong
                return jsonify({"status": "already_processed"}), 200
            flag_attention(booking, f"{shown} received but could not be confirmed: {e}")
            return jsonify({"error": "Payment confirmation failed", "details": str(e)}), 500

    elif event in ("cancelled", "failed"):
        if booking.status == "booked" and booking.source == "website":
            cancel_booking(booking.id)

    else:
        return jsonify({"error": "Unknown payment event"}), 400

    return jsonify({"status": "received"}), 200


@app.route("/", methods=["GET"])
def health_check():
    return jsonify({"status": "relay is running"})
