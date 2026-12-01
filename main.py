from fastapi import Depends, FastAPI, Request,Form,HTTPException
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
import os
import re
from datetime import date,timedelta
from fastapi.responses import RedirectResponse
from sqlalchemy.exc import IntegrityError
from models import DonorProfile,RecipientProfile,BloodRequest,DonorResponse
from security import hash_password,verify_csrf,remove_session, verify_password
from fastapi.staticfiles import StaticFiles

from database import get_db
from models import User
from security import (
    SESSION_COOKIE,
    SESSION_LIFETIME,
    create_session,
    get_session,
)

app = FastAPI(title="BloodConnect")
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")


def render_page(request: Request, db: Session, page_name: str, **context):
    token = request.cookies.get(SESSION_COOKIE)
    server_session = get_session(db, token)
    new_token = None

    if server_session is None:
        new_token, server_session = create_session(db)

    user = None
    if server_session.user_id is not None:
        user = db.get(User, server_session.user_id)
        if user is not None and not user.is_active:
            user = None

    context.update(
        request=request,
        user=user,
        csrf_token=server_session.csrf_token,
    )

    response = templates.TemplateResponse(
        request=request,
        name=page_name,
        context=context,
    )

    if new_token:
        response.set_cookie(
            key=SESSION_COOKIE,
            value=new_token,
            max_age=int(SESSION_LIFETIME.total_seconds()),
            httponly=True,
            secure=False,
            samesite="lax",
        )

    return response


@app.get("/")
def home(request: Request, db: Session = Depends(get_db)):
    return render_page(request, db, "home.html")

@app.get("/register/{role}")
def register_page(role: str, request: Request, db: Session = Depends(get_db)):
    if role not in ("donor", "recipient"):
        raise HTTPException(status_code=404)

    return render_page(request, db, "register.html", role=role)


@app.post("/register/{role}")
def register(
    role: str,
    request: Request,
    full_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    phone: str = Form(...),
    city: str = Form(...),
    locality: str = Form(...),
    pin_code: str = Form(...),
    blood_group: str = Form(""),
    age: str = Form(""),
    last_donation_date: str = Form(""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    if role not in ("donor", "recipient"):
        raise HTTPException(status_code=404)

    server_session = get_session(
        db,
        request.cookies.get(SESSION_COOKIE),
    )
    if not verify_csrf(server_session, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid form token")

    full_name = full_name.strip()
    email = email.strip().lower()

    def show_error(message):
        return render_page(
            request,
            db,
            "register.html",
            role=role,
            error=message,
            full_name=full_name,
            email=email,
        )

    if not all([full_name, email, password, phone, city, locality, pin_code]):
        return show_error("Please complete all required fields.")

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return show_error("Enter a valid email address.")

    if len(password) < 8:
        return show_error("Password must have at least 8 characters.")

    if db.query(User).filter(User.email == email).first():
        return show_error("That email address is already registered.")

    user = User(
        full_name=full_name,
        email=email,
        password_hash=hash_password(password),
        phone=phone.strip(),
        role=role,
    )

    try:
        db.add(user)
        db.flush()

        if role == "donor":
            allowed_groups = ("A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-")
            if blood_group not in allowed_groups:
                db.rollback()
                return show_error("Choose a valid blood group.")

            try:
                donor_age = int(age)
            except ValueError:
                db.rollback()
                return show_error("Enter your age as a number.")

            if donor_age < 1:
                db.rollback()
                return show_error("Age must be a positive number.")

            donation_date = None
            if last_donation_date:
                try:
                    donation_date = date.fromisoformat(last_donation_date)
                except ValueError:
                    db.rollback()
                    return show_error("Enter a valid last donation date.")

            db.add(
                DonorProfile(
                    user_id=user.id,
                    blood_group=blood_group,
                    age=donor_age,
                    city=city.strip(),
                    locality=locality.strip(),
                    pin_code=pin_code.strip(),
                    last_donation_date=donation_date,
                    is_verified=False,
                )
            )
        else:
            db.add(
                RecipientProfile(
                    user_id=user.id,
                    city=city.strip(),
                    locality=locality.strip(),
                    pin_code=pin_code.strip(),
                )
            )

        db.commit()

    except IntegrityError:
        db.rollback()
        return show_error("That email address is already registered.")

    return RedirectResponse(
        url="/login?registered=1",
        status_code=303,
    )

@app.get("/login")
def login_page(request: Request, db: Session = Depends(get_db)):
    registered = request.query_params.get("registered") == "1"
    return render_page(
        request,
        db,
        "login.html",
        registered=registered,
    )


@app.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    old_session = get_session(db, request.cookies.get(SESSION_COOKIE))

    if not verify_csrf(old_session, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid form token")

    user = (
        db.query(User)
        .filter(User.email == email.strip().lower())
        .first()
    )

    if (
        user is None
        or not user.is_active
        or not verify_password(password, user.password_hash)
    ):
        return render_page(
            request,
            db,
            "login.html",
            error="Email or password is incorrect, or the account is inactive.",
        )

    remove_session(db, old_session)
    new_token, _ = create_session(db, user.id)

    response = RedirectResponse("/dashboard", status_code=303)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=new_token,
        max_age=int(SESSION_LIFETIME.total_seconds()),
        httponly=True,
        secure=False,
        samesite="lax",
    )
    return response

def signed_in_user(request: Request, db: Session):
    server_session = get_session(
        db,
        request.cookies.get(SESSION_COOKIE),
    )

    if server_session is None or server_session.user_id is None:
        return None

    user = db.get(User, server_session.user_id)

    if user is None or not user.is_active:
        remove_session(db, server_session)
        return None

    return user


@app.get("/dashboard")
def dashboard(request: Request, db: Session = Depends(get_db)):
    user = signed_in_user(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user.role == "donor":
        return RedirectResponse("/donor/dashboard", status_code=303)

    if user.role == "recipient":
        return RedirectResponse("/recipient/dashboard", status_code=303)

    return RedirectResponse("/admin", status_code=303)


@app.get("/donor/dashboard")
def donor_dashboard(request: Request, db: Session = Depends(get_db)):
    user = signed_in_user(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user.role != "donor":
        raise HTTPException(status_code=403, detail="Donor access required")

    open_requests = (
        db.query(BloodRequest)
        .filter(BloodRequest.status == "Open")
        .order_by(BloodRequest.created_at.desc())
        .all()
    )

    return render_page(
        request,
        db,
        "donor_dashboard.html",
        profile=user.donor_profile,
        requests=open_requests,
    )


@app.get("/recipient/dashboard")
def recipient_dashboard(request: Request, db: Session = Depends(get_db)):
    user = signed_in_user(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user.role != "recipient":
        raise HTTPException(status_code=403, detail="Recipient access required")

    return render_page(
        request,
        db,
        "recipient_dashboard.html",
        profile=user.recipient_profile,
    )


@app.post("/logout")
def logout(
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    server_session = get_session(
        db,
        request.cookies.get(SESSION_COOKIE),
    )

    if not verify_csrf(server_session, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid form token")

    remove_session(db, server_session)

    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response


def donor_for_request(request: Request, db: Session):
    user = signed_in_user(request, db)

    if user is None:
        return None

    if user.role != "donor":
        raise HTTPException(status_code=403, detail="Donor access required")

    if user.donor_profile is None:
        raise HTTPException(status_code=404, detail="Donor profile not found")

    return user

@app.get("/donor/profile")
def donor_profile_page(request: Request, db: Session = Depends(get_db)):
    user = donor_for_request(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    return render_page(
        request,
        db,
        "donor_profile.html",
        profile=user.donor_profile,
    )

@app.get("/donor/profile/edit")
def donor_profile_edit_page(request: Request, db: Session = Depends(get_db)):
    user = donor_for_request(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    return render_page(
        request,
        db,
        "donor_edit.html",
        profile=user.donor_profile,
    )


@app.post("/donor/profile/edit")
def update_donor_profile(
    request: Request,
    full_name: str = Form(...),
    phone: str = Form(...),
    blood_group: str = Form(...),
    age: str = Form(...),
    city: str = Form(...),
    locality: str = Form(...),
    pin_code: str = Form(...),
    last_donation_date: str = Form(""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    server_session = get_session(db, request.cookies.get(SESSION_COOKIE))

    if not verify_csrf(server_session, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid form token")

    user = donor_for_request(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)

    if blood_group not in ("A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"):
        return render_page(
            request, db, "donor_edit.html",
            profile=user.donor_profile,
            error="Choose a valid blood group.",
        )

    try:
        donor_age = int(age)
    except ValueError:
        donor_age = 0

    if donor_age < 1:
        return render_page(
            request, db, "donor_edit.html",
            profile=user.donor_profile,
            error="Enter a valid age.",
        )

    donation_date = None
    if last_donation_date:
        try:
            donation_date = date.fromisoformat(last_donation_date)
        except ValueError:
            return render_page(
                request, db, "donor_edit.html",
                profile=user.donor_profile,
                error="Enter a valid donation date.",
            )

    user.full_name = full_name.strip()
    user.phone = phone.strip()

    profile = user.donor_profile
    profile.blood_group = blood_group
    profile.age = donor_age
    profile.city = city.strip()
    profile.locality = locality.strip()
    profile.pin_code = pin_code.strip()
    profile.last_donation_date = donation_date

    db.commit()
    return RedirectResponse("/donor/profile", status_code=303)


@app.post("/donor/availability")
def update_donor_availability(
    request: Request,
    availability: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    server_session = get_session(db, request.cookies.get(SESSION_COOKIE))

    if not verify_csrf(server_session, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid form token")

    user = donor_for_request(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)

    if availability not in ("available", "unavailable"):
        raise HTTPException(status_code=400, detail="Invalid availability")

    user.donor_profile.is_available = availability == "available"
    db.commit()

    return RedirectResponse("/donor/profile", status_code=303)

def recipient_for_request(request: Request, db: Session):
    user = signed_in_user(request, db)

    if user is None:
        return None

    if user.role != "recipient":
        raise HTTPException(status_code=403, detail="Recipient access required")

    if user.recipient_profile is None:
        raise HTTPException(status_code=404, detail="Recipient profile not found")

    return user


@app.get("/recipient/profile")
def recipient_profile_page(request: Request, db: Session = Depends(get_db)):
    user = recipient_for_request(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    return render_page(
        request,
        db,
        "recipient_profile.html",
        profile=user.recipient_profile,
    )


@app.get("/recipient/profile/edit")
def recipient_profile_edit_page(request: Request, db: Session = Depends(get_db)):
    user = recipient_for_request(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    return render_page(
        request,
        db,
        "recipient_edit.html",
        profile=user.recipient_profile,
    )


@app.post("/recipient/profile/edit")
def update_recipient_profile(
    request: Request,
    full_name: str = Form(...),
    phone: str = Form(...),
    city: str = Form(...),
    locality: str = Form(...),
    pin_code: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    server_session = get_session(db, request.cookies.get(SESSION_COOKIE))

    if not verify_csrf(server_session, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid form token")

    user = recipient_for_request(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)

    user.full_name = full_name.strip()
    user.phone = phone.strip()
    user.recipient_profile.city = city.strip()
    user.recipient_profile.locality = locality.strip()
    user.recipient_profile.pin_code = pin_code.strip()

    db.commit()
    return RedirectResponse("/recipient/profile", status_code=303)

@app.get("/donors/search")
def donor_search(
    request: Request,
    blood_group: str = "",
    city: str = "",
    locality: str = "",
    pin_code: str = "",
    db: Session = Depends(get_db),
):
    user = signed_in_user(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user.role != "recipient":
        raise HTTPException(status_code=403, detail="Recipient access required")

    policy_value = os.getenv("DONATION_ELIGIBILITY_DAYS")
    donors = []
    policy_message = ""

    if not policy_value or not policy_value.isdigit() or int(policy_value) < 1:
        policy_message = (
            "Donor eligibility is not configured yet. Ask your instructor "
            "which donation policy interval the project should use."
        )
    else:
        cutoff_date = date.today() - timedelta(days=int(policy_value))

        query = (
            db.query(DonorProfile)
            .join(User, DonorProfile.user_id == User.id)
            .filter(
                User.is_active.is_(True),
                User.role == "donor",
                DonorProfile.is_verified.is_(True),
                DonorProfile.last_donation_date.isnot(None),
                DonorProfile.last_donation_date <= cutoff_date,
            )
        )

        if blood_group:
            query = query.filter(DonorProfile.blood_group == blood_group)
        if city:
            query = query.filter(DonorProfile.city.ilike(f"%{city.strip()}%"))
        if locality:
            query = query.filter(
                DonorProfile.locality.ilike(f"%{locality.strip()}%")
            )
        if pin_code:
            query = query.filter(DonorProfile.pin_code == pin_code.strip())

        donors = query.order_by(DonorProfile.city, DonorProfile.locality).all()

    return render_page(
        request,
        db,
        "donor_search.html",
        donors=donors,
        policy_message=policy_message,
        filters={
            "blood_group": blood_group,
            "city": city,
            "locality": locality,
            "pin_code": pin_code,
        },
    )

@app.get("/requests/new")
def new_request_page(request: Request, db: Session = Depends(get_db)):
    user = recipient_for_request(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    return render_page(request, db, "request_new.html")


@app.post("/requests/new")
def create_request(
    request: Request,
    blood_group: str = Form(...),
    units_required: str = Form(...),
    hospital_name: str = Form(...),
    location: str = Form(...),
    required_date: str = Form(...),
    description: str = Form(""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    server_session = get_session(db, request.cookies.get(SESSION_COOKIE))

    if not verify_csrf(server_session, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid form token")

    user = recipient_for_request(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)

    allowed_groups = ("A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-")
    if blood_group not in allowed_groups:
        return render_page(request, db, "request_new.html", error="Choose a valid blood group.")

    try:
        units = int(units_required)
        needed_on = date.fromisoformat(required_date)
    except ValueError:
        return render_page(request, db, "request_new.html", error="Enter valid units and a valid required date.")

    if units < 1 or not hospital_name.strip() or not location.strip():
        return render_page(request, db, "request_new.html", error="Complete all required fields. Units must be positive.")

    blood_request = BloodRequest(
        recipient_id=user.id,
        blood_group=blood_group,
        units_required=units,
        hospital_name=hospital_name.strip(),
        location=location.strip(),
        required_date=needed_on,
        description=description.strip(),
        status="Open",
    )

    db.add(blood_request)
    db.commit()

    return RedirectResponse("/requests", status_code=303)


@app.get("/requests")
def requests_page(request: Request, db: Session = Depends(get_db)):
    user = signed_in_user(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    query = db.query(BloodRequest)

    if user.role == "recipient":
        query = query.filter(BloodRequest.recipient_id == user.id)
    elif user.role == "donor":
        query = query.filter(BloodRequest.status == "Open")

    user_requests = query.order_by(BloodRequest.created_at.desc()).all()

    return render_page(
        request,
        db,
        "requests.html",
        requests=user_requests,
    )

@app.post("/requests/{request_id}/respond")
def respond_to_request(
    request_id: int,
    request: Request,
    response_status: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    server_session = get_session(db, request.cookies.get(SESSION_COOKIE))

    if not verify_csrf(server_session, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid form token")

    user = signed_in_user(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user.role != "donor" or user.donor_profile is None:
        raise HTTPException(status_code=403, detail="Donor access required")

    if not user.donor_profile.is_verified:
        raise HTTPException(status_code=403, detail="Your donor profile must be verified first")

    if response_status not in ("Accepted", "Declined"):
        raise HTTPException(status_code=400, detail="Invalid response")

    blood_request = db.get(BloodRequest, request_id)
    if blood_request is None or blood_request.status != "Open":
        raise HTTPException(status_code=404, detail="Open request not found")

    donor_response = (
        db.query(DonorResponse)
        .filter(
            DonorResponse.donor_id == user.id,
            DonorResponse.request_id == request_id,
        )
        .first()
    )

    if donor_response is None:
        donor_response = DonorResponse(
            donor_id=user.id,
            request_id=request_id,
            status=response_status,
        )
        db.add(donor_response)
    else:
        donor_response.status = response_status

    db.commit()
    return RedirectResponse("/requests", status_code=303)

@app.post("/requests/{request_id}/status")
def change_request_status(
    request_id: int,
    request: Request,
    new_status: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    server_session = get_session(db, request.cookies.get(SESSION_COOKIE))

    if not verify_csrf(server_session, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid form token")

    user = signed_in_user(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)

    blood_request = db.get(BloodRequest, request_id)
    if blood_request is None:
        raise HTTPException(status_code=404, detail="Request not found")

    is_owner = (
        user.role == "recipient"
        and blood_request.recipient_id == user.id
    )
    if not is_owner and user.role != "admin":
        raise HTTPException(status_code=403, detail="You cannot change this request")

    if new_status not in ("Open", "Fulfilled", "Closed"):
        raise HTTPException(status_code=400, detail="Invalid request status")

    blood_request.status = new_status
    db.commit()

    return RedirectResponse("/requests", status_code=303)

@app.get("/admin")
def admin_verifications(request: Request, db: Session = Depends(get_db)):
    user = signed_in_user(request, db)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required")

    total_users = db.query(User).count()
    verified_donors = (
        db.query(DonorProfile)
        .filter(DonorProfile.is_verified.is_(True))
        .count()
    )
    active_requests = (
        db.query(BloodRequest)
        .filter(BloodRequest.status == "Open")
        .count()
    )
    pending_donors = (
        db.query(DonorProfile)
        .filter(DonorProfile.verification_status == "Pending")
        .order_by(DonorProfile.id.desc())
        .all()
    )
    recent_requests = (
        db.query(BloodRequest)
        .order_by(BloodRequest.created_at.desc())
        .limit(5)
        .all()
    )

    return render_page(
        request,
        db,
        "admin_dashboard.html",
        total_users=total_users,
        verified_donors=verified_donors,
        active_requests=active_requests,
        pending_donors=pending_donors,
        recent_requests=recent_requests,
    )

@app.post("/admin/donors/{donor_id}/verification")
def update_donor_verification(
    donor_id: int,
    request: Request,
    decision: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
):
    server_session = get_session(db, request.cookies.get(SESSION_COOKIE))

    if not verify_csrf(server_session, csrf_token):
        raise HTTPException(status_code=403, detail="Invalid form token")

    user = signed_in_user(request, db)
    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required")

    if decision not in ("Verified", "Rejected"):
        raise HTTPException(status_code=400, detail="Invalid verification decision")

    donor = db.get(DonorProfile, donor_id)
    if donor is None:
        raise HTTPException(status_code=404, detail="Donor not found")

    donor.verification_status = decision
    donor.is_verified = decision == "Verified"
    db.commit()

    return RedirectResponse("/admin", status_code=303)




