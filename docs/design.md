# BloodConnect design

## Main database tables

User: id, full_name, email (unique), password_hash, phone, role, is_active, created_at

DonorProfile: id, user_id (one profile per user), blood_group, age, city, locality, pin_code, last_donation_date, is_available, is_verified

RecipientProfile: id, user_id (one profile per user), city, locality, pin_code

BloodRequest: id, recipient_id (links to User), blood_group, units_required, hospital_name, location, required_date, description, status, created_at

DonorResponse: id, donor_id (links to User), request_id (links to BloodRequest), status, responded_at

Relationships:
- A user has one donor profile or one recipient profile.
- A recipient can create many requests.
- Donors and requests can each have many responses.

## User flows

Donor: register → log in → view/edit profile → await admin verification → set availability → view open requests → respond → log out.

Recipient: register → log in → create request → search donors by blood group/location/PIN code → track own requests → mark fulfilled or closed → log out.

Admin: log in → review donors → verify/reject donors → manage accounts → monitor requests → log out.

Reject duplicate email, invalid form data, inactive accounts, unauthorized role access, changes to another recipient’s request, and responses to fulfilled or closed requests.

## Main routes

Public: GET /, GET+POST /register/donor, GET+POST /register/recipient, GET+POST /login

Signed-in: POST /logout, GET /requests, GET /requests/{request_id}

Donor: GET /donor/profile, GET+POST /donor/profile/edit, POST /donor/availability, POST /requests/{request_id}/respond

Recipient: GET /donors/search, GET+POST /requests/new, POST /requests/{request_id}/status

Admin: GET /admin, POST /admin/donors/{donor_id}/verify

## Form rules

Use GET for donor search. Use POST for registration, login, logout, profile edits, availability, requests, responses, and admin actions. Protect every state-changing POST form with CSRF. Redirect after successful POSTs.