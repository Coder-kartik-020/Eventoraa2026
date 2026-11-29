import os
import random
from functools import wraps
from bson import ObjectId
from flask import Flask, render_template, request, redirect, url_for, session, flash
from pymongo import MongoClient
from dotenv import load_dotenv
import bcrypt

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev_secret_key")

mongo_uri = os.getenv("MONGO_URI", "").strip()
db = None
users_col = None
events_col = None
bookings_col = None

if mongo_uri:
    client = MongoClient(mongo_uri)
    db = client["eventora_db"]
    users_col = db["users"]
    events_col = db["events"]
    bookings_col = db["bookings"]


def login_required(role=None):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if "user_email" not in session:
                flash("Please log in first.", "error")
                return redirect(url_for("login"))
            if role and session.get("role") != role:
                flash("You do not have access to this portal.", "error")
                return redirect(url_for("login"))
            return func(*args, **kwargs)
        return wrapper
    return decorator


@app.route("/", methods=["GET"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        admin_email = os.getenv("ADMIN_EMAIL", "").strip().lower()
        admin_pass = os.getenv("ADMIN_PASS", "")
        if admin_email and email == admin_email and password == admin_pass:
            session["user_email"] = email
            session["name"] = "Admin"
            session["role"] = "admin"
            flash("Logged in to Admin Dashboard.", "success")
            return redirect(url_for("admin_dashboard"))

        if users_col is None:
            flash("MongoDB is not connected. Set MONGO_URI in .env first.", "error")
            return render_template("login.html", active_tab="login")

        user = users_col.find_one({"email": email})
        if user and bcrypt.checkpw(password.encode("utf-8"), user["password"]):
            session["user_email"] = user["email"]
            session["name"] = user.get("name", "Student")
            session["role"] = user.get("role", "student")
            if session["role"] == "admin":
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("student_dashboard"))

        flash("Invalid email or password.", "error")

    return render_template("login.html", active_tab="login")


@app.route("/send-register-otp", methods=["POST"])
def send_register_otp():
    if users_col is None:
        flash("MongoDB is not connected. Set MONGO_URI in .env first.", "error")
        return render_template("login.html", active_tab="register")

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    if not name or not email or len(password) < 6:
        flash("Name, valid email, and password (min 6 chars) are required.", "error")
        return render_template("login.html", active_tab="register")

    if users_col.find_one({"email": email}):
        flash("Email already registered. Please log in.", "error")
        return render_template("login.html", active_tab="login")

    otp = f"{random.randint(100000, 999999)}"
    hashed_password = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

    session["pending_reg"] = {
        "name": name,
        "email": email,
        "password": hashed_password.decode("utf-8"),
        "otp": otp,
    }

    flash("OTP generated. Verify it to create your student account.", "success")
    return render_template(
        "login.html",
        active_tab="register",
        pending_reg=session["pending_reg"],
        demo_otp=otp,
    )


@app.route("/verify-register-otp", methods=["POST"])
def verify_register_otp():
    pending = session.get("pending_reg")
    entered_otp = request.form.get("otp", "").strip()

    if not pending:
        flash("OTP session expired. Please send OTP again.", "error")
        return render_template("login.html", active_tab="register")

    if entered_otp != pending.get("otp"):
        flash("Invalid OTP. Try again.", "error")
        return render_template(
            "login.html",
            active_tab="register",
            pending_reg=pending,
            demo_otp=pending.get("otp"),
        )

    if users_col is None:
        flash("MongoDB is not connected. Set MONGO_URI in .env first.", "error")
        return render_template("login.html", active_tab="register")

    users_col.insert_one({
        "name": pending["name"],
        "email": pending["email"],
        "password": pending["password"].encode("utf-8"),
        "role": "student",
    })

    session.pop("pending_reg", None)
    session["user_email"] = pending["email"]
    session["name"] = pending["name"]
    session["role"] = "student"

    flash("Student account created successfully!", "success")
    return redirect(url_for("student_dashboard"))


@app.route("/student/dashboard")
@login_required(role="student")
def student_dashboard():
    events = list(events_col.find()) if events_col is not None else []
    my_bookings = (
        list(bookings_col.find({"student_email": session["user_email"]}))
        if bookings_col is not None
        else []
    )
    return render_template(
        "student_dashboard.html",
        events=events,
        bookings=my_bookings,
        email=session.get("user_email"),
        name=session.get("name", "Student"),
    )


@app.route("/student/register/<event_id>", methods=["POST"])
@login_required(role="student")
def student_register_event(event_id):
    if events_col is None or bookings_col is None:
        flash("Database not connected.", "error")
        return redirect(url_for("student_dashboard"))

    event = events_col.find_one({"_id": ObjectId(event_id)})
    if not event:
        flash("Event not found.", "error")
        return redirect(url_for("student_dashboard"))

    if int(event.get("seats", 0)) <= 0:
        flash("No seats available for this event.", "error")
        return redirect(url_for("student_dashboard"))

    existing = bookings_col.find_one({
        "event_id": str(event["_id"]),
        "student_email": session["user_email"],
        "status": {"$in": ["Pending", "Accepted"]},
    })
    if existing:
        flash("You have already submitted a registration form for this event.", "error")
        return redirect(url_for("student_dashboard"))

    reg_name = request.form.get("name", "").strip()
    enrollment_id = request.form.get("enrollment_id", "").strip()
    course = request.form.get("course", "").strip()
    contact_number = request.form.get("contact_number", "").strip()
    is_team_event = bool(event.get("is_team_event", False))
    team_name = request.form.get("team_name", "").strip() if is_team_event else ""
    team_members = request.form.get("team_members", "").strip() if is_team_event else ""

    if not reg_name or not enrollment_id or not course or not contact_number:
        flash("Name, Enrollment ID, Course, and Contact Number are required.", "error")
        return redirect(url_for("student_dashboard"))

    if is_team_event and (not team_name or not team_members):
        flash("Team Name and Number of Members in Team are required for team events.", "error")
        return redirect(url_for("student_dashboard"))

    bookings_col.insert_one({
        "event_id": str(event["_id"]),
        "event_title": event["title"],
        "is_team_event": is_team_event,
        "student_email": session["user_email"],
        "student_name": reg_name,
        "enrollment_id": enrollment_id,
        "course": course,
        "contact_number": contact_number,
        "team_name": team_name,
        "team_members": team_members,
        "status": "Pending",
        "status_message": "Your registration form is pending admin review.",
    })
    flash("Registration form submitted successfully.", "success")
    return redirect(url_for("student_dashboard"))


@app.route("/admin/dashboard")
@login_required(role="admin")
def admin_dashboard():
    events = list(events_col.find()) if events_col is not None else []
    bookings = list(bookings_col.find()) if bookings_col is not None else []

    grouped_registrations = []
    for ev in events:
        ev_id_str = str(ev["_id"])
        applicants = [
            b for b in bookings
            if b.get("event_id") == ev_id_str or b.get("event_title") == ev.get("title")
        ]
        grouped_registrations.append({
            "event": ev,
            "applicants": applicants,
        })

    return render_template(
        "admin_dashboard.html",
        events=events,
        grouped_registrations=grouped_registrations,
        email=session.get("user_email"),
    )


@app.route("/admin/events/create", methods=["POST"])
@login_required(role="admin")
def admin_create_event():
    if events_col is None:
        flash("Database not connected.", "error")
        return redirect(url_for("admin_dashboard"))

    title = request.form.get("title", "").strip()
    date = request.form.get("date", "").strip()
    venue = request.form.get("venue", "").strip()
    description = request.form.get("description", "").strip()
    seats = int(request.form.get("seats", "0"))
    event_type = request.form.get("event_type", "solo").strip().lower()
    is_team_event = event_type == "team"

    if not title or seats < 0:
        flash("Valid event title and seat count are required.", "error")
        return redirect(url_for("admin_dashboard"))

    events_col.insert_one({
        "title": title,
        "date": date,
        "venue": venue,
        "description": description,
        "seats": seats,
        "is_team_event": is_team_event,
    })
    flash("Event created successfully!", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/events/<event_id>/delete", methods=["POST"])
@login_required(role="admin")
def admin_delete_event(event_id):
    if events_col is None:
        flash("Database not connected.", "error")
        return redirect(url_for("admin_dashboard"))

    events_col.delete_one({"_id": ObjectId(event_id)})
    if bookings_col is not None:
        bookings_col.delete_many({"event_id": event_id})
    flash("Event deleted.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/bookings/<booking_id>/accept", methods=["POST"])
@login_required(role="admin")
def admin_accept_booking(booking_id):
    if events_col is None or bookings_col is None:
        flash("Database not connected.", "error")
        return redirect(url_for("admin_dashboard"))

    booking = bookings_col.find_one({"_id": ObjectId(booking_id)})
    if not booking:
        flash("Registration form not found.", "error")
        return redirect(url_for("admin_dashboard"))

    if booking.get("status") != "Accepted":
        event = events_col.find_one({"_id": ObjectId(booking["event_id"])})
        if not event or int(event.get("seats", 0)) <= 0:
            flash("No seats available to accept this form.", "error")
            return redirect(url_for("admin_dashboard"))
        events_col.update_one({"_id": event["_id"]}, {"$inc": {"seats": -1}})

    bookings_col.update_one(
        {"_id": ObjectId(booking_id)},
        {
            "$set": {
                "status": "Accepted",
                "status_message": "Your form has been accepted.",
            }
        },
    )
    flash("Form accepted.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/bookings/<booking_id>/reject", methods=["POST"])
@login_required(role="admin")
def admin_reject_booking(booking_id):
    if bookings_col is None:
        flash("Database not connected.", "error")
        return redirect(url_for("admin_dashboard"))

    booking = bookings_col.find_one({"_id": ObjectId(booking_id)})
    if not booking:
        flash("Registration form not found.", "error")
        return redirect(url_for("admin_dashboard"))

    if booking.get("status") == "Accepted" and events_col is not None:
        events_col.update_one({"_id": ObjectId(booking["event_id"])}, {"$inc": {"seats": 1}})

    bookings_col.update_one(
        {"_id": ObjectId(booking_id)},
        {
            "$set": {
                "status": "Rejected",
                "status_message": "Your form has been rejected.",
            }
        },
    )
    flash("Form rejected.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True, port=5000)