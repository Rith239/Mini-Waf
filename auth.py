"""
Auth routes — login / logout for the admin dashboard.
Uses Flask session (cookie-based) for simplicity.
"""

from flask import (Blueprint, render_template, request,
                   redirect, url_for, session, flash, current_app)

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin_logged_in"):
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        cfg_user = current_app.config["ADMIN_USERNAME"]
        cfg_pass = current_app.config["ADMIN_PASSWORD"]

        if username == cfg_user and password == cfg_pass:
            session["admin_logged_in"] = True
            session.permanent = True
            return redirect(url_for("dashboard.index"))
        flash("Invalid credentials. Please try again.", "error")

    return render_template("login.html")


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
