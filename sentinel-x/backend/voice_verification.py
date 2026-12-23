
import secrets
import time
import re
import unicodedata

# Temporary voice challenge storage
voice_challenges = {}

CHALLENGE_VALIDITY = 120


def normalize_phrase(phrase):
    """
    Normalize speech text:
    - Ignore uppercase/lowercase
    - Ignore punctuation
    - Normalize Unicode
    - Remove extra spaces
    """
    if not isinstance(phrase, str):
        return ""

    phrase = unicodedata.normalize("NFKC", phrase)
    phrase = phrase.casefold().strip()

    phrase = re.sub(r"[^\w\s]", "", phrase)
    phrase = re.sub(r"\s+", " ", phrase)

    return phrase.strip()


def generate_voice_challenge(username):

    phrase = secrets.choice([
        "SENTINEL secure access",
        "Verify my identity",
        "Protect my account",
        "Secure connection active"
    ])

    challenge_id = secrets.token_urlsafe(16)

    voice_challenges[challenge_id] = {
        "username": username.strip(),
        "phrase": phrase,
        "expires_at": time.time() + CHALLENGE_VALIDITY,
        "used": False
    }

    print("\n--- VOICE CHALLENGE CREATED ---")
    print("Username:", username)
    print("Challenge phrase:", repr(phrase))
    print("Challenge ID:", challenge_id)

    return {
        "challenge_id": challenge_id,
        "phrase": phrase,
        "valid_for_seconds": CHALLENGE_VALIDITY
    }


def verify_voice_challenge(username, challenge_id, spoken_phrase):

    challenge = voice_challenges.get(challenge_id)

    if not challenge:
        print("VOICE ERROR: Invalid challenge ID")
        return False, "Invalid voice challenge. Generate a new challenge."

    if challenge["used"]:
        return False, "Challenge already used. Generate a new challenge."

    if time.time() > challenge["expires_at"]:
        voice_challenges.pop(challenge_id, None)
        return False, "Voice challenge expired. Generate a new challenge."

    if challenge["username"].strip().casefold() != username.strip().casefold():
        return False, "Username mismatch"

    expected = normalize_phrase(challenge["phrase"])
    received = normalize_phrase(spoken_phrase)

    # Debug information in backend terminal
    print("\n--- VOICE VERIFICATION DEBUG ---")
    print("EXPECTED:", repr(expected))
    print("RECEIVED:", repr(received))
    print("USERNAME:", repr(username))
    print("CHALLENGE ID:", challenge_id)

    if not received:
        return False, "No voice phrase detected. Please use the microphone again."

    if received != expected:
        return False, (
            "Voice phrase does not match. "
            "Please generate a new challenge and speak the displayed phrase."
        )

    challenge["used"] = True

    print("VOICE VERIFICATION: SUCCESS")

    return True, "Voice phrase verified successfully"
