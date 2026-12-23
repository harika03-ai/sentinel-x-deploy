
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime
import secrets
import time

from risk_engine import calculate_risk
from aace_engine import evaluate_access
from database import initialize_database, save_event, get_all_events

from verification import (
    initialize_verification,
    register_security_questions,
    get_security_questions,
    verify_security_answer,
    get_registration_question_pool,
    register_user_account,
    authenticate_user,
    get_failed_login_count
)

from device_trust import (
    initialize_device_table,
    register_trusted_device,
    is_trusted_device
)

from voice_verification import (
    generate_voice_challenge,
    verify_voice_challenge
)

from threat_memory import (
    initialize_threat_memory,
    remember_threat,
    get_threat_history,
    get_threat_insights
)


app = FastAPI(title="SENTINEL-X Security System")


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)


# Temporary verification token storage
verification_tokens = {}

TOKEN_VALIDITY = 300


# Initialize databases
initialize_database()
initialize_verification()
initialize_device_table()
initialize_threat_memory()


# -----------------------------------------
# REQUEST MODELS
# -----------------------------------------

class SecurityEvent(BaseModel):
    username: str
    device: str
    os: str = "Windows"
    trusted_device: bool = False
    device_token: Optional[str] = None
    unusual_location: bool = False
    failed_logins: int = 0
    suricata_alert: bool = False
    suspicious_traffic: bool = False
    verification_token: Optional[str] = None


class SecurityQuestion(BaseModel):
    question: str
    answer: str


class RegisterQuestionsRequest(BaseModel):
    username: str
    questions: List[SecurityQuestion]


class VerifyAnswerRequest(BaseModel):
    username: str
    question_id: int
    answer: str


class RegisterAccountRequest(BaseModel):
    username: str
    password: str
    questions: List[SecurityQuestion]


class LoginRequest(BaseModel):
    username: str
    password: str
    device: str = "Browser-Device"
    os: str = "Windows"
    device_token: Optional[str] = None
    unusual_location: bool = False
    suricata_alert: bool = False
    suspicious_traffic: bool = False


class RegisterDeviceRequest(BaseModel):
    username: str
    device: str


class VoiceChallengeRequest(BaseModel):
    username: str


class VoiceVerifyRequest(BaseModel):
    username: str
    challenge_id: str
    spoken_phrase: str


# -----------------------------------------
# HOME
# -----------------------------------------

@app.get("/")
def home():
    return {
        "message": "SENTINEL-X is running successfully!"
    }


# -----------------------------------------
# REGISTRATION QUESTION POOL
# -----------------------------------------

@app.get("/registration/questions")
def registration_questions():

    questions = get_registration_question_pool()

    return {
        "success": True,
        "questions": questions,
        "selection_required": 2
    }


# -----------------------------------------
# CREATE NEW ACCOUNT
# -----------------------------------------

@app.post("/auth/register")
def register_account(request: RegisterAccountRequest):

    result = register_user_account(
        request.username,
        request.password,
        [
            question.model_dump()
            for question in request.questions
        ]
    )

    if not result["success"]:
        raise HTTPException(
            status_code=400,
            detail=result["message"]
        )

    return {
        "success": True,
        "message": "Account created successfully",
        "username": request.username,
        "security_questions_registered": 2
    }


# -----------------------------------------
# USER LOGIN
# -----------------------------------------

@app.post("/auth/login")
def login(request: LoginRequest):

    username = request.username.strip()

    password_valid = authenticate_user(
        username,
        request.password
    )

    # Wrong password
    if not password_valid:

        failed_count = get_failed_login_count(username)

        if failed_count == 0:
            failed_count = 1

        trusted = is_trusted_device(
            username,
            request.device,
            request.device_token
        )

        login_event = {
            "username": username,
            "device": request.device,
            "os": request.os,
            "trusted_device": trusted,
            "unusual_location": request.unusual_location,
            "failed_logins": failed_count,
            "suricata_alert": request.suricata_alert,
            "suspicious_traffic": request.suspicious_traffic
        }

        risk_data = calculate_risk(login_event)

        access_result = evaluate_access(
            risk_data["risk_score"],
            verified=False
        )

        record = {
            "username": username,
            "device": request.device,
            "os": request.os,
            "time": datetime.now().isoformat(),
            "trusted_device": trusted,
            "verified": False,
            **risk_data,
            **access_result
        }

        save_event(record)

        remember_threat(
            username=username,
            device=request.device,
            risk_score=risk_data["risk_score"],
            action=access_result["access"],
            reasons=", ".join(
                risk_data.get("reasons", [])
            )
        )

        raise HTTPException(
            status_code=401,
            detail={
                "success": False,
                "message": "Invalid username or password",
                "failed_logins": failed_count,
                "risk_score": risk_data["risk_score"],
                "access": access_result["access"]
            }
        )

    # Correct password
    return {
        "success": True,
        "message": "Password verified successfully",
        "username": username,
        "failed_logins": 0,
        "next_step": "DEVICE_AND_SECURITY_VERIFICATION"
    }


# -----------------------------------------
# REGISTER TRUSTED DEVICE
# -----------------------------------------

@app.post("/devices/register")
def register_device(request: RegisterDeviceRequest):

    token = register_trusted_device(
        request.username,
        request.device
    )

    return {
        "success": True,
        "message": "Device registered successfully",
        "username": request.username,
        "device": request.device,
        "device_token": token
    }


# -----------------------------------------
# SECURITY EVENT AND AACE EVALUATION
# -----------------------------------------

@app.post("/events")
def receive_event(event: SecurityEvent):

    verified = False

    trusted = is_trusted_device(
        event.username,
        event.device,
        event.device_token
    )

    # Validate verification token
    if event.verification_token:

        token_data = verification_tokens.get(
            event.verification_token
        )

        if not token_data:
            raise HTTPException(
                status_code=401,
                detail="Invalid or already used verification token"
            )

        if time.time() > token_data["expires_at"]:

            verification_tokens.pop(
                event.verification_token,
                None
            )

            raise HTTPException(
                status_code=401,
                detail="Verification token expired"
            )

        if token_data["username"] != event.username:
            raise HTTPException(
                status_code=401,
                detail="Verification token username mismatch"
            )

        verified = True

        verification_tokens.pop(
            event.verification_token,
            None
        )

    # Use server-side failed login count
    failed_count = get_failed_login_count(
        event.username
    )

    risk_data = event.model_dump()

    risk_data["trusted_device"] = trusted
    risk_data["failed_logins"] = max(
        event.failed_logins,
        failed_count
    )

    result = calculate_risk(risk_data)

    access_result = evaluate_access(
        result["risk_score"],
        verified=verified
    )

    record = {
        "username": event.username,
        "device": event.device,
        "os": event.os,
        "time": datetime.now().isoformat(),
        "trusted_device": trusted,
        "verified": verified,
        **result,
        **access_result
    }

    save_event(record)

    remember_threat(
        username=event.username,
        device=event.device,
        risk_score=result["risk_score"],
        action=access_result["access"],
        reasons=", ".join(
            result.get("reasons", [])
        )
    )

    return record


# -----------------------------------------
# DASHBOARD
# -----------------------------------------

@app.get("/dashboard")
def dashboard():

    events = get_all_events()

    return {
        "total_events": len(events),

        "active_connections": sum(
            1 for event in events
            if event.get(
                "access",
                event.get("action")
            ) == "ALLOW"
        ),

        "blocked": sum(
            1 for event in events
            if event.get(
                "access",
                event.get("action")
            ) == "BLOCK"
        ),

        "alerts": sum(
            1 for event in events
            if event["risk_score"] >= 50
        ),

        "events": events[:30]
    }


# -----------------------------------------
# THREAT MEMORY
# -----------------------------------------

@app.get("/threat-memory/{username}")
def threat_memory(username: str):

    history = get_threat_history(username)

    return {
        "username": username,
        "total_records": len(history),
        "threat_history": history
    }


# -----------------------------------------
# THREAT INSIGHTS
# -----------------------------------------

@app.get("/threat-insights/{username}")
def threat_insights(username: str):

    return get_threat_insights(username)


# -----------------------------------------
# LEGACY SECURITY QUESTION REGISTRATION
# -----------------------------------------

@app.post("/verification/register")
def register_questions(request: RegisterQuestionsRequest):

    result = register_security_questions(
        request.username,
        [
            question.model_dump()
            for question in request.questions
        ]
    )

    if not result["success"]:
        raise HTTPException(
            status_code=400,
            detail=result["message"]
        )

    return result


# -----------------------------------------
# GET 5 QUESTIONS FOR VERIFICATION
# -----------------------------------------

@app.get("/verification/questions/{username}")
def get_questions(username: str):

    questions = get_security_questions(username)

    if not questions:
        raise HTTPException(
            status_code=404,
            detail="No security questions registered for this user"
        )

    return {
        "username": username,
        "questions": questions,
        "registered_answers_required": 2
    }


# -----------------------------------------
# VERIFY SECURITY ANSWER
# -----------------------------------------

@app.post("/verification/verify")
def verify_answer(request: VerifyAnswerRequest):

    verified = verify_security_answer(
        request.username,
        request.question_id,
        request.answer
    )

    if not verified:
        raise HTTPException(
            status_code=401,
            detail="Incorrect security answer"
        )

    token = secrets.token_urlsafe(32)

    verification_tokens[token] = {
        "username": request.username,
        "expires_at": time.time() + TOKEN_VALIDITY
    }

    return {
        "verified": True,
        "message": "Security verification successful",
        "verification_token": token,
        "valid_for_seconds": TOKEN_VALIDITY
    }


# -----------------------------------------
# VOICE CHALLENGE
# -----------------------------------------

@app.post("/voice/challenge")
def create_voice_challenge(request: VoiceChallengeRequest):

    challenge = generate_voice_challenge(
        request.username
    )

    return {
        "success": True,
        "username": request.username,
        **challenge
    }


# -----------------------------------------
# VOICE VERIFICATION
# -----------------------------------------

@app.post("/voice/verify")
def verify_voice(request: VoiceVerifyRequest):

    verified, message = verify_voice_challenge(
        request.username,
        request.challenge_id,
        request.spoken_phrase
    )

    if not verified:
        raise HTTPException(
            status_code=401,
            detail=message
        )

    token = secrets.token_urlsafe(32)

    verification_tokens[token] = {
        "username": request.username,
        "expires_at": time.time() + TOKEN_VALIDITY
    }

    return {
        "verified": True,
        "message": message,
        "verification_token": token,
        "valid_for_seconds": TOKEN_VALIDITY
    }
