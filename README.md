# Login Attempt Control System

## Workora Cyber Security Internship – Task 5

## About the Project

The Login Attempt Control System is a Python-based project developed to protect user accounts from repeated failed login attempts and brute-force attacks.

It tracks failed login attempts and applies security measures such as progressive delays, account lockouts and IP address blocking to prevent unauthorized access.

## Features

- Tracks failed login attempts for each account.
- Applies progressive delays after consecutive failed attempts.
- Locks an account for 15 minutes after 5 consecutive failed attempts.
- Blocks an IP address after repeated failed login attempts.
- Records login attempts and security events in audit logs.
- Generates an audit summary for security monitoring.
- Simulates brute-force and password-spraying attacks.
- Replays sample login events for testing.

## Technologies Used

- Python 3.10+
- JSON
- CSV
- JSONL
- Built-in Python modules

## Project Files

| File / Folder | Description |
|---|---|
| `guard.py` | Handles login checks, delays, account lockouts and IP blocking. |
| `audit.py` | Records security events and generates audit summaries. |
| `login.py` | Provides login testing and event replay. |
| `attack.py` | Simulates brute-force and password-spraying attacks. |
| `users.py` | Contains practice user accounts. |
| `check.py` | Runs project checks. |
| `data/` | Contains sample user accounts, password guesses and login events. |
| `Screenshots/` | Contains screenshots of project testing. |
| `README.md` | Project documentation. |

## How to Run the Project

Open the project folder in the terminal and run the following commands.

### 1. Brute-force attack test

```bash
python attack.py
```

### 2. Password-spraying test

```bash
python attack.py --spray
```

### 3. Replay login events

```bash
python login.py --replay data/login-events.csv
```

### 4. Generate audit summary

```bash
python audit.py audit-replay.jsonl --out audit-summary.txt
```

### 5. Manual account lockout test

```bash
python login.py --lockout-minutes 1
```

### 6. Run project checks

```bash
python check.py
```

## Test Results

The project was tested using the provided practice accounts and sample data.

### Brute-force Attack

**Without the guard:**
- Total attempts: 400
- Attempts checked: 400
- Refused attempts: 0
- Lockouts: 0
- Password found: Yes, at guess 400.

**With the guard:**
- Total attempts: 1,800
- Attempts checked: 20
- Refused attempts: 1,780
- Lockouts: 4
- Password found: No.

With the guard enabled, reaching guess 400 would take approximately 20 hours.

### Password Spraying Attack

**Without protection:**
- 50 attempts were checked.
- A practice account was compromised.

**With protection:**
- Total attempts: 50
- Attempts checked: 20
- Refused attempts: 30
- IP address blocks: 1
- Accounts compromised: 0

### Login Event Replay

The replay test produced the following results:

| Result | Count |
|---|---:|
| Total sign-in attempts | 421 |
| Successful logins | 89 |
| Wrong passwords | 49 |
| Refused: account locked | 250 |
| Refused: address blocked | 30 |
| Refused: too soon | 3 |
| Account lockouts | 4 |
| IP address blocks | 1 |

## Audit Logs

The project generates the following audit files:

- `audit-brute-force.jsonl` – Records the brute-force test events.
- `audit-spray.jsonl` – Records the password-spraying test events.
- `audit-replay.jsonl` – Records the replay test events.
- `audit-summary.txt` – Contains a summary of the replay audit log.

## Screenshots

The following screenshots show the project execution and testing results.

1. **All checks passed.png** – Shows all 16 project checks passing.
2. **Brute-force test and replay.png** – Shows the brute-force attack results and login event replay.
3. **lockout test.png** – Shows the manual account lockout test.

## Conclusion

This project helped me understand how repeated failed login attempts can be controlled using progressive delays, account lockouts and IP address blocking.

It also helped me learn about brute-force attacks, password spraying, login security and audit logging.

All tests were performed using the provided practice accounts and sample data. No real login systems were targeted.