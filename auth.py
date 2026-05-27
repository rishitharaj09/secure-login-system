import os

import pyotp
import qrcode

from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session
)

from flask_login import (
    login_user,
    logout_user,
    login_required,
    current_user
)

from extensions import (
    db,
    bcrypt
)

from models.user import User

from utils.validators import (
    validate_password,
    validate_user_email
)

auth_bp = Blueprint(
    "auth",
    __name__
)


# REGISTER
@auth_bp.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get(
            "username",
            ""
        ).strip()

        email = request.form.get(
            "email",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        if not username or not email or not password:

            flash("All fields are required")

            return redirect(
                url_for("auth.register")
            )

        valid_password, message = validate_password(
            password
        )

        if not valid_password:

            flash(message)

            return redirect(
                url_for("auth.register")
            )

        if not validate_user_email(email):

            flash("Invalid email")

            return redirect(
                url_for("auth.register")
            )

        existing_user = User.query.filter(
            (User.username == username) |
            (User.email == email)
        ).first()

        if existing_user:

            flash("User already exists")

            return redirect(
                url_for("auth.register")
            )

        hashed_password = bcrypt.generate_password_hash(
            password
        ).decode("utf-8")

        new_user = User(
            username=username,
            email=email,
            password=hashed_password
        )

        db.session.add(new_user)

        db.session.commit()

        flash("Registration successful")

        return redirect(
            url_for("auth.login")
        )

    return render_template(
        "register.html"
    )


# LOGIN
@auth_bp.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get(
            "email",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        user = User.query.filter_by(
            email=email
        ).first()

        if user and bcrypt.check_password_hash(
            user.password,
            password
        ):

            if user.twofa_secret:

                session["temp_user_id"] = user.id

                return redirect(
                    url_for("auth.verify_2fa")
                )

            login_user(user)

            flash("Login successful")

            return redirect(
                url_for("dashboard.dashboard")
            )

        flash("Invalid credentials")

    return render_template(
        "login.html"
    )


# LOGOUT
@auth_bp.route("/logout")
@login_required
def logout():

    logout_user()

    flash("Logged out successfully")

    return redirect(
        url_for("auth.login")
    )


# SETUP 2FA
@auth_bp.route("/setup-2fa")
@login_required
def setup_2fa():

    user = db.session.get(
        User,
        int(current_user.id)
    )

    if not user.twofa_secret:

        user.twofa_secret = pyotp.random_base32()

        db.session.commit()

    uri = pyotp.TOTP(
        user.twofa_secret
    ).provisioning_uri(
        name=user.email,
        issuer_name="SecureLoginApp"
    )

    img = qrcode.make(uri)

    if not os.path.exists("static"):

        os.makedirs("static")

    img.save(
        "static/qrcode.png"
    )

    return render_template(
        "setup_2fa.html"
    )


# VERIFY 2FA
@auth_bp.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():

    if request.method == "POST":

        code = request.form.get(
            "code",
            ""
        )

        user_id = session.get(
            "temp_user_id"
        )

        if not user_id:

            flash("Session expired")

            return redirect(
                url_for("auth.login")
            )

        user = db.session.get(
            User,
            int(user_id)
        )

        if not user:

            flash("User not found")

            return redirect(
                url_for("auth.login")
            )

        totp = pyotp.TOTP(
            user.twofa_secret
        )

        if totp.verify(code):

            login_user(user)

            session.pop(
                "temp_user_id",
                None
            )

            flash("2FA successful")

            return redirect(
                url_for("dashboard.dashboard")
            )

        flash("Invalid OTP")

    return render_template(
        "verify_2fa.html"
    )