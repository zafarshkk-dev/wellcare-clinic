# Wellcare Clinic
### Smart Clinic Appointment & Queue Management System

Wellcare Clinic is a role-based clinic management web application built for the PromptIgnite hackathon. It helps patients book appointments and follow their queue status while giving doctors and clinic staff tools to manage appointments and availability.

## Features

### Patient portal
- Register and sign in
- Find doctors by specialization
- View consultation fees and available time slots
- Book appointments and receive an appointment ID and token
- View appointment status, queue position and appointment history
- Cancel eligible bookings

### Doctor portal
- View appointments assigned to the signed-in doctor
- Monitor the doctor's queue
- Update appointment status

### Staff portal
- View daily appointment and waiting summaries
- Manage doctor profiles and availability slots
- Update appointment status and emergency priority
- View doctor-wise appointment and cancellation analytics

### Queue and live updates
- Queue position and estimated waiting time
- Emergency-priority ordering
- Live updates using Server-Sent Events (SSE)

## Technology
- **Frontend:** HTML, CSS and JavaScript
- **Backend:** Python 3 (standard library HTTP server and REST-style API)
- **Database:** SQLite
- **Authentication:** Session-based login with salted PBKDF2-SHA256 password hashes

## Project structure

```text
wellcare-clinic/
├── server.py          # API routes, authentication, database schema and seed data
├── run.bat            # Windows launcher
├── README.md          # Project documentation
├── .gitignore         # Excludes generated database and local files
└── static/
    └── index.html     # Frontend application
```

## Requirements
- Python 3.8 or newer
- A modern web browser
- No third-party Python packages are required

## Run on Windows

1. Download or clone this repository.
2. Open the project folder.
3. Double-click `run.bat`.
4. The server starts and opens the application at [http://localhost:8000](http://localhost:8000).

## Run manually

From the project directory:

```bash
python server.py
```

Then open [http://localhost:8000](http://localhost:8000).

Keep the terminal window running while using the application. The server listens on port 8000 by default.

## Demo accounts

| Role | Email | Password |
|---|---|---|
| Patient | `p1@demo.in` | `demo123` |
| Doctor | `anita@wellcare.clinic` | `doctor123` |
| Doctor | `neha@wellcare.clinic` | `doctor123` |
| Staff | `staff@wellcare.clinic` | `staff123` |

These are demonstration credentials for local evaluation. Change or remove demo accounts before any real deployment.

## Database

On first startup, the application creates `clinic.db` automatically and seeds demonstration data. The database is stored locally beside `server.py`.

The database contains tables for:
- Doctors and users
- Login sessions and login audit events
- Doctor availability slots
- Appointments and appointment status events
- Notifications

To reset the demo data, stop the server and delete `clinic.db`. Restarting the server recreates the database and seed data.

The database and SQLite journal files are intentionally excluded from Git by `.gitignore`; they are generated at runtime.

## Security and booking safeguards

- Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes.
- API routes enforce role-based access on the server.
- Patients can access only their own appointment records.
- Doctors are restricted to their own assigned appointments.
- Booking uses a database transaction and checks slot availability to reduce double-booking conflicts.

## Notes

This project is a hackathon/academic demonstration. It is not intended for handling real patient records or production clinical workflows without further security, privacy, compliance, deployment and operational review.

## Contributors

Developed as a four-member hackathon team. Update this section with the final team member names and individual contributions before submission.

---

**Project:** Wellcare Clinic  
**Category:** Smart Clinic Appointment & Queue Management  
