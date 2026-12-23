
import sqlite3
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError
)

DATABASE_NAME = "sentinel.db"
password_hasher = PasswordHasher()


# 10 predefined security questions
QUESTION_BANK = [
    "What was the name of your first school?",
    "What is the name of your childhood best friend?",
    "What was your favourite childhood game?",
    "What is the name of your favourite teacher?",
    "What is your favourite childhood memory?",
    "What was the name of your first pet?",
    "Which city were you born in?",
    "What is your favourite movie?",
    "What was your childhood nickname?",
    "What is your favourite book?"
]


def get_connection():
    connection = sqlite3.connect(
        DATABASE_NAME,
        timeout=30
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection


def initialize_verification():
    connection = get_connection()

    try:
        connection.execute("PRAGMA journal_mode = WAL")

        # User accounts
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                failed_logins INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Security questions
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_questions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                question TEXT NOT NULL,
                answer_hash TEXT NOT NULL
            )
        """)

        connection.commit()

    finally:
        connection.close()


# Check whether an account exists
def user_exists(username):
    connection = get_connection()

    try:
        row = connection.execute("""
            SELECT id FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        return row is not None

    finally:
        connection.close()


# Display 5 random questions during registration
def get_registration_question_pool():
    return secrets.SystemRandom().sample(
        QUESTION_BANK,
        5
    )


# Create a new account with exactly 2 security questions
def register_user_account(username, password, questions):

    username = username.strip()

    if len(username) < 3:
        return {
            "success": False,
            "message": "Username must contain at least 3 characters"
        }

    if len(password) < 8:
        return {
            "success": False,
            "message": "Password must contain at least 8 characters"
        }

    if len(questions) != 2:
        return {
            "success": False,
            "message": "Select exactly 2 security questions"
        }

    selected_questions = [
        item["question"].strip()
        for item in questions
    ]

    if len(set(selected_questions)) != 2:
        return {
            "success": False,
            "message": "Select 2 different questions"
        }

    if any(q not in QUESTION_BANK for q in selected_questions):
        return {
            "success": False,
            "message": "Invalid security question selected"
        }

    if any(not item["answer"].strip() for item in questions):
        return {
            "success": False,
            "message": "Answers cannot be empty"
        }

    password_hash = password_hasher.hash(password)

    connection = get_connection()

    try:
        connection.execute("""
            INSERT INTO users (username, password_hash)
            VALUES (?, ?)
        """, (username, password_hash))

        for item in questions:
            answer_hash = password_hasher.hash(
                item["answer"].strip().lower()
            )

            connection.execute("""
                INSERT INTO security_questions
                (username, question, answer_hash)
                VALUES (?, ?, ?)
            """, (
                username,
                item["question"].strip(),
                answer_hash
            ))

        connection.commit()

        return {
            "success": True,
            "message": "Account and security questions registered successfully"
        }

    except sqlite3.IntegrityError:
        connection.rollback()

        return {
            "success": False,
            "message": "Username already exists"
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Verify username and password
def authenticate_user(username, password):

    connection = get_connection()

    try:
        row = connection.execute("""
            SELECT password_hash
            FROM users
            WHERE username = ?
        """, (username.strip(),)).fetchone()

        if not row:
            return False

        try:
            valid = password_hasher.verify(
                row["password_hash"],
                password
            )

        except (
            VerifyMismatchError,
            VerificationError,
            InvalidHashError
        ):
            valid = False

        if valid:
            connection.execute("""
                UPDATE users
                SET failed_logins = 0
                WHERE username = ?
            """, (username.strip(),))

        else:
            connection.execute("""
                UPDATE users
                SET failed_logins = failed_logins + 1
                WHERE username = ?
            """, (username.strip(),))

        connection.commit()

        return valid

    finally:
        connection.close()


# Get failed login count
def get_failed_login_count(username):

    connection = get_connection()

    try:
        row = connection.execute("""
            SELECT failed_logins
            FROM users
            WHERE username = ?
        """, (username.strip(),)).fetchone()

        return row["failed_logins"] if row else 0

    finally:
        connection.close()


# Legacy security-question registration
def register_security_questions(username, questions):

    if len(questions) < 2:
        return {
            "success": False,
            "message": "Provide at least 2 questions"
        }

    connection = get_connection()

    try:
        connection.execute("""
            DELETE FROM security_questions
            WHERE username = ?
        """, (username,))

        for item in questions:
            answer_hash = password_hasher.hash(
                item["answer"].strip().lower()
            )

            connection.execute("""
                INSERT INTO security_questions
                (username, question, answer_hash)
                VALUES (?, ?, ?)
            """, (
                username,
                item["question"],
                answer_hash
            ))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

    return {
        "success": True,
        "message": "Security questions registered"
    }


# Display 5 questions during suspicious login:
# 2 registered questions + 3 decoy questions
def get_security_questions(username):

    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT id, question
            FROM security_questions
            WHERE username = ?
        """, (username,)).fetchall()

    finally:
        connection.close()

    if len(rows) < 2:
        return []

    randomizer = secrets.SystemRandom()

    registered = randomizer.sample(list(rows), 2)

    registered_names = {
        row["question"] for row in registered
    }

    decoys = [
        question
        for question in QUESTION_BANK
        if question not in registered_names
    ]

    decoy_questions = randomizer.sample(decoys, 3)

    result = [
        {
            "id": row["id"],
            "question": row["question"]
        }
        for row in registered
    ]

    # Negative IDs identify decoy questions.
    for question in decoy_questions:
        result.append({
            "id": -secrets.randbelow(1000000) - 1,
            "question": question
        })

    randomizer.shuffle(result)

    return result


# Verify a selected security answer
def verify_security_answer(username, question_id, answer):

    connection = get_connection()

    try:
        row = connection.execute("""
            SELECT answer_hash
            FROM security_questions
            WHERE username = ? AND id = ?
        """, (username, question_id)).fetchone()

    finally:
        connection.close()

    if not row:
        return False

    try:
        return password_hasher.verify(
            row["answer_hash"],
            answer.strip().lower()
        )

    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError
    ):
        return False
