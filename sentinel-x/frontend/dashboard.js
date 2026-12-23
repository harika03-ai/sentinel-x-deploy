
const API = "http://127.0.0.1:8000";

let currentUsername = "";
let currentChallengeId = "";
let securityQuestions = [];
let registrationQuestions = [];
let verificationToken = null;
let accessDecision = null;
let voiceRecognition = null;


// ========================================
// COMMON HELPERS
// ========================================

async function readResponse(response) {
    let data = {};

    try {
        data = await response.json();
    } catch {
        throw new Error("Invalid response received from backend.");
    }

    if (!response.ok) {
        const detail = data.detail;
        let errorMessage = "Request failed.";

        if (typeof detail === "string") {
            errorMessage = detail;
        } else if (detail && typeof detail === "object") {
            errorMessage =
                detail.message ||
                detail.error ||
                JSON.stringify(detail);
        }

        throw new Error(errorMessage);
    }

    return data;
}


function showMessage(elementId, message, success = false) {
    const element = document.getElementById(elementId);

    if (!element) return;

    element.textContent = message;
    element.style.color = success ? "#32e6d0" : "#ff617d";
}


function getDecisionAccess(data) {
    return String(data?.access || data?.action || "").toUpperCase();
}


// ========================================
// PASSWORD SHOW / HIDE
// ========================================

function togglePasswordVisibility(inputId, button) {
    const input = document.getElementById(inputId);

    if (!input) return;

    if (input.type === "password") {
        input.type = "text";
        button.textContent = "🙈";
    } else {
        input.type = "password";
        button.textContent = "👁";
    }
}


// ========================================
// SCREEN MANAGEMENT
// ========================================

function showScreen(screenId) {
    const screens = [
        "loginScreen",
        "registerScreen",
        "questionsScreen",
        "voiceScreen",
        "accessScreen"
    ];

    screens.forEach(id => {
        const element = document.getElementById(id);

        if (element) {
            element.hidden = id !== screenId;
        }
    });

    const appShell = document.getElementById("appShell");

    if (appShell) {
        appShell.style.display =
            screenId === "appShell" ? "block" : "none";
    }

    if (screenId !== "voiceScreen") {
        stopVoiceRecognition();
    }
}


// ========================================
// REGISTRATION STEP 1
// LOAD FIVE QUESTIONS
// ========================================

async function loadRegistrationQuestions() {
    const container = document.getElementById(
        "registrationQuestionsContainer"
    );

    const message = document.getElementById("registerMessage");

    if (!container) return;

    container.replaceChildren();

    const loading = document.createElement("p");
    loading.textContent = "Loading registration questions...";
    container.appendChild(loading);

    if (message) message.textContent = "";

    try {
        const response = await fetch(`${API}/registration/questions`);
        const data = await readResponse(response);

        registrationQuestions = data.questions || [];

        if (registrationQuestions.length < 2) {
            throw new Error("Registration questions are unavailable.");
        }

        container.replaceChildren();

        registrationQuestions.forEach((question, index) => {
            const wrapper = document.createElement("div");
            wrapper.className = "registration-question";

            const checkbox = document.createElement("input");
            checkbox.type = "checkbox";
            checkbox.id = `registerQuestion${index}`;
            checkbox.value = question;

            const label = document.createElement("label");
            label.htmlFor = checkbox.id;
            label.textContent = question;

            const answer = document.createElement("input");
            answer.type = "text";
            answer.id = `registerAnswer${index}`;
            answer.placeholder = "Enter your answer";
            answer.disabled = true;
            answer.autocomplete = "off";

            checkbox.addEventListener("change", () => {
                const selected = container.querySelectorAll(
                    'input[type="checkbox"]:checked'
                );

                if (selected.length > 2) {
                    checkbox.checked = false;
                    showMessage(
                        "registerMessage",
                        "You can select only TWO questions."
                    );
                    return;
                }

                answer.disabled = !checkbox.checked;

                if (message) message.textContent = "";
            });

            wrapper.append(checkbox, label, answer);
            container.appendChild(wrapper);
        });

    } catch (error) {
        container.textContent = "Could not load questions.";
        showMessage("registerMessage", error.message);
    }
}


// ========================================
// REGISTRATION STEP 2
// CREATE ACCOUNT
// ========================================

async function registerAccount() {
    const username = document.getElementById(
        "registerUsername"
    ).value.trim();

    const password = document.getElementById(
        "registerPassword"
    ).value;

    const confirmPassword = document.getElementById(
        "registerConfirmPassword"
    ).value;

    const selectedQuestions = [];

    registrationQuestions.forEach((question, index) => {
        const checkbox = document.getElementById(
            `registerQuestion${index}`
        );

        const answerInput = document.getElementById(
            `registerAnswer${index}`
        );

        if (checkbox?.checked) {
            selectedQuestions.push({
                question: question,
                answer: answerInput.value.trim()
            });
        }
    });

    if (!username || !password || !confirmPassword) {
        showMessage("registerMessage", "Please fill in all account fields.");
        return;
    }

    if (username.length < 3) {
        showMessage("registerMessage", "Username must contain at least 3 characters.");
        return;
    }

    if (password.length < 8) {
        showMessage("registerMessage", "Password must contain at least 8 characters.");
        return;
    }

    if (password !== confirmPassword) {
        showMessage("registerMessage", "Passwords do not match.");
        return;
    }

    if (selectedQuestions.length !== 2) {
        showMessage("registerMessage", "Please select exactly TWO security questions.");
        return;
    }

    if (selectedQuestions.some(item => !item.answer)) {
        showMessage("registerMessage", "Please answer both selected questions.");
        return;
    }

    const button = document.querySelector(
        '#registerScreen button[onclick="registerAccount()"]'
    );

    if (button) {
        button.disabled = true;
        button.textContent = "CREATING ACCOUNT...";
    }

    try {
        const response = await fetch(`${API}/auth/register`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username,
                password,
                questions: selectedQuestions
            })
        });

        const data = await readResponse(response);

        if (data.success === false) {
            throw new Error(data.message || "Registration failed.");
        }

        document.getElementById("loginUsername").value = username;
        document.getElementById("loginPassword").value = "";

        showScreen("loginScreen");

        showMessage(
            "loginMessage",
            "Account created successfully! Login using your password.",
            true
        );

    } catch (error) {
        showMessage("registerMessage", error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "CREATE ACCOUNT";
        }
    }
}


// ========================================
// LOGIN STEP 1
// PASSWORD VERIFICATION
// ========================================

async function startLogin() {
    const username = document.getElementById(
        "loginUsername"
    ).value.trim();

    const password = document.getElementById(
        "loginPassword"
    ).value;

    if (!username || !password) {
        showMessage("loginMessage", "Please enter username and password.");
        return;
    }

    if (password.length < 8) {
        showMessage("loginMessage", "Please enter a valid password.");
        return;
    }

    currentUsername = username;
    currentChallengeId = "";
    verificationToken = null;
    accessDecision = null;
    securityQuestions = [];

    const loginButton = document.querySelector(
        '#loginScreen button[onclick="startLogin()"]'
    );

    if (loginButton) {
        loginButton.disabled = true;
        loginButton.textContent = "VERIFYING...";
    }

    showMessage("loginMessage", "Verifying your account password...", true);

    try {
        const response = await fetch(`${API}/auth/login`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username,
                password,
                device: "Browser-Device",
                os: "Windows"
            })
        });

        const data = await readResponse(response);

        if (!data.success) {
            throw new Error(data.message || "Password verification failed.");
        }

        showMessage(
            "loginMessage",
            "Password verified. Loading security questions...",
            true
        );

        const questionResponse = await fetch(
            `${API}/verification/questions/${encodeURIComponent(username)}`
        );

        const questionData = await readResponse(questionResponse);

        securityQuestions = questionData.questions || [];

        if (securityQuestions.length !== 5) {
            throw new Error("Five security questions were not received from the server.");
        }

        displaySecurityQuestions();
        showScreen("questionsScreen");

    } catch (error) {
        showMessage("loginMessage", error.message);

    } finally {
        if (loginButton) {
            loginButton.disabled = false;
            loginButton.textContent = "CONTINUE";
        }
    }
}


// ========================================
// SECURITY QUESTIONS
// DISPLAY FIVE OPTIONS
// ========================================

function displaySecurityQuestions() {
    const container = document.getElementById(
        "securityQuestionsContainer"
    );

    container.replaceChildren();

    const instruction = document.createElement("p");
    instruction.textContent =
        "Select exactly TWO questions and enter your answers.";

    container.appendChild(instruction);

    securityQuestions.forEach((item, index) => {
        const wrapper = document.createElement("div");
        wrapper.className = "question-item";

        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.id = `securitySelect${index}`;

        const label = document.createElement("label");
        label.htmlFor = checkbox.id;
        label.textContent = item.question;

        const answer = document.createElement("input");
        answer.type = "text";
        answer.id = `securityAnswer${index}`;
        answer.placeholder = "Enter your answer";
        answer.disabled = true;
        answer.autocomplete = "off";

        checkbox.addEventListener("change", () => {
            const selected = container.querySelectorAll(
                'input[type="checkbox"]:checked'
            );

            if (selected.length > 2) {
                checkbox.checked = false;
                showMessage("questionsMessage", "You can select only TWO questions.");
                return;
            }

            answer.disabled = !checkbox.checked;
            document.getElementById("questionsMessage").textContent = "";
        });

        wrapper.append(checkbox, label, answer);
        container.appendChild(wrapper);
    });
}


// ========================================
// VERIFY EXACTLY TWO ANSWERS
// ========================================

async function verifySecurityQuestions() {
    const selected = [];

    securityQuestions.forEach((item, index) => {
        const checkbox = document.getElementById(
            `securitySelect${index}`
        );

        const answerInput = document.getElementById(
            `securityAnswer${index}`
        );

        if (checkbox?.checked) {
            selected.push({
                item,
                answer: answerInput.value.trim()
            });
        }
    });

    if (selected.length !== 2) {
        showMessage("questionsMessage", "Please select exactly TWO questions.");
        return;
    }

    if (selected.some(item => !item.answer)) {
        showMessage("questionsMessage", "Please enter answers for both questions.");
        return;
    }

    const button = document.querySelector(
        '#questionsScreen button[onclick="verifySecurityQuestions()"]'
    );

    if (button) {
        button.disabled = true;
        button.textContent = "VERIFYING...";
    }

    showMessage("questionsMessage", "Verifying your security answers...", true);

    try {
        let latestToken = null;

        for (const selectedItem of selected) {
            const questionId =
                selectedItem.item.question_id ??
                selectedItem.item.id;

            const response = await fetch(`${API}/verification/verify`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    username: currentUsername,
                    question_id: questionId,
                    answer: selectedItem.answer
                })
            });

            const data = await readResponse(response);

            if (data.success === false) {
                throw new Error(data.message || "Security answer verification failed.");
            }

            latestToken =
                data.verification_token || data.token || latestToken;

            if (!latestToken) {
                throw new Error("Verification token was not generated.");
            }
        }

        verificationToken = latestToken;
        await generateVoiceChallenge();

    } catch (error) {
        showMessage("questionsMessage", error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "VERIFY IDENTITY";
        }
    }
}


// ========================================
// VOICE RECOGNITION UI
// CREATE MICROPHONE BUTTON
// ========================================

function setupVoiceRecognitionControls() {
    const phraseInput = document.getElementById("spokenPhrase");

    if (!phraseInput) return;

    let micButton = document.getElementById("voiceMicButton");

    if (!micButton) {
        micButton = document.createElement("button");
        micButton.id = "voiceMicButton";
        micButton.type = "button";
        micButton.textContent = "🎤 START MICROPHONE";

        phraseInput.insertAdjacentElement("afterend", micButton);

        micButton.addEventListener("click", startVoiceRecognition);
    }

    let status = document.getElementById("voiceRecognitionStatus");

    if (!status) {
        status = document.createElement("p");
        status.id = "voiceRecognitionStatus";
        status.textContent = "Click the microphone and speak the displayed phrase.";
        status.style.color = "#32e6d0";

        micButton.insertAdjacentElement("afterend", status);
    }

    micButton.disabled = false;
    micButton.textContent = "🎤 START MICROPHONE";
}


// ========================================
// START BROWSER SPEECH RECOGNITION
// ========================================

function startVoiceRecognition() {
    const SpeechRecognition =
        window.SpeechRecognition ||
        window.webkitSpeechRecognition;

    if (!SpeechRecognition) {
        showMessage(
            "voiceMessage",
            "Speech recognition is not supported. Please use Google Chrome."
        );
        return;
    }

    if (voiceRecognition) {
        stopVoiceRecognition();
    }

    const micButton = document.getElementById("voiceMicButton");
    const status = document.getElementById("voiceRecognitionStatus");
    const phraseInput = document.getElementById("spokenPhrase");

    voiceRecognition = new SpeechRecognition();

    // English speech recognition.
    voiceRecognition.lang = "en-IN";
    voiceRecognition.continuous = false;
    voiceRecognition.interimResults = false;
    voiceRecognition.maxAlternatives = 1;

    phraseInput.value = "";

    if (micButton) {
        micButton.disabled = true;
        micButton.textContent = "🎙 LISTENING...";
    }

    if (status) {
        status.textContent = "Listening... Speak the displayed security phrase clearly.";
        status.style.color = "#f59e0b";
    }

    showMessage("voiceMessage", "Microphone is active. Please speak now.", true);

    voiceRecognition.onresult = (event) => {
        const transcript = event.results[0][0].transcript;

        phraseInput.value = transcript;

        if (status) {
            status.textContent = "Speech captured successfully. Check the recognized text below.";
            status.style.color = "#32e6d0";
        }

        showMessage(
            "voiceMessage",
            "Voice converted to text. Now click VERIFY VOICE CHALLENGE.",
            true
        );
    };

    voiceRecognition.onerror = (event) => {
        let message = "Could not recognize your speech.";

        if (event.error === "not-allowed") {
            message = "Microphone permission denied. Allow microphone access in Chrome.";
        } else if (event.error === "no-speech") {
            message = "No speech detected. Please try speaking again.";
        } else if (event.error === "network") {
            message = "Speech recognition network error. Check your internet connection.";
        }

        if (status) {
            status.textContent = message;
            status.style.color = "#ff617d";
        }

        showMessage("voiceMessage", message);
    };

    voiceRecognition.onend = () => {
        if (micButton) {
            micButton.disabled = false;
            micButton.textContent = "🎤 START MICROPHONE";
        }

        voiceRecognition = null;
    };

    try {
        voiceRecognition.start();
    } catch (error) {
        voiceRecognition = null;

        if (micButton) {
            micButton.disabled = false;
            micButton.textContent = "🎤 START MICROPHONE";
        }

        showMessage("voiceMessage", "Could not start microphone: " + error.message);
    }
}


// ========================================
// STOP VOICE RECOGNITION
// ========================================

function stopVoiceRecognition() {
    if (voiceRecognition) {
        try {
            voiceRecognition.stop();
        } catch (error) {
            console.log("Voice recognition already stopped.");
        }

        voiceRecognition = null;
    }

    const micButton = document.getElementById("voiceMicButton");

    if (micButton) {
        micButton.disabled = false;
        micButton.textContent = "🎤 START MICROPHONE";
    }
}


// ========================================
// GENERATE VOICE CHALLENGE
// ========================================

async function generateVoiceChallenge() {
    showMessage("voiceMessage", "Generating your security phrase...", true);

    try {
        const response = await fetch(`${API}/voice/challenge`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username: currentUsername
            })
        });

        const data = await readResponse(response);

        currentChallengeId = data.challenge_id;

        document.getElementById("voicePhrase").textContent =
            data.phrase;

        document.getElementById("spokenPhrase").value = "";

        setupVoiceRecognitionControls();

        showScreen("voiceScreen");

    } catch (error) {
        showMessage("questionsMessage", error.message);
        showScreen("questionsScreen");
    }
}


// ========================================
// VERIFY VOICE CHALLENGE
// ========================================

async function verifyVoice() {
    const spokenPhrase = document.getElementById(
        "spokenPhrase"
    ).value.trim();

    if (!spokenPhrase) {
        showMessage("voiceMessage", "Please speak the displayed security phrase using the microphone.");
        return;
    }

    const button = document.querySelector(
        '#voiceScreen button[onclick="verifyVoice()"]'
    );

    if (button) {
        button.disabled = true;
        button.textContent = "VERIFYING...";
    }

    showMessage("voiceMessage", "Verifying your recognized security phrase...", true);

    try {
        const response = await fetch(`${API}/voice/verify`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username: currentUsername,
                challenge_id: currentChallengeId,
                spoken_phrase: spokenPhrase
            })
        });

        const data = await readResponse(response);

        if (data.success === false) {
            throw new Error(data.message || "Voice challenge verification failed.");
        }

        stopVoiceRecognition();

        await submitSecurityEvent(
            verificationToken || data.verification_token
        );

    } catch (error) {
        showMessage("voiceMessage", error.message);

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "VERIFY VOICE CHALLENGE";
        }
    }
}


// ========================================
// AACE ACCESS EVALUATION
// ========================================

async function submitSecurityEvent(token) {
    if (!token) {
        showMessage("voiceMessage", "Security verification token is missing.");
        return;
    }

    showMessage("voiceMessage", "Evaluating device trust and access risk...", true);

    try {
        const response = await fetch(`${API}/events`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username: currentUsername,
                device: "Browser-Device",
                os: "Windows",
                unusual_location: false,
                suricata_alert: false,
                suspicious_traffic: false,
                verification_token: token
            })
        });

        const data = await readResponse(response);

        accessDecision = data;

        const decision = getDecisionAccess(data);

        document.getElementById("accessStatus").textContent =
            decision || "UNKNOWN";

        document.getElementById("accessReason").textContent =
            data.reason ||
            data.access_reason ||
            "No reason provided.";

        document.getElementById("accessRisk").textContent =
            `Risk Score: ${data.risk_score ?? "--"}/100`;

        const status = document.getElementById("accessStatus");

        status.style.color =
            decision === "ALLOW" ? "#22c55e" :
            decision === "BLOCK" ? "#ef4444" :
            "#f59e0b";

        const dashboardButton = document.querySelector(
            '#accessScreen button[onclick="openDashboard()"]'
        );

        const allowed = decision === "ALLOW";

        if (dashboardButton) {
            dashboardButton.disabled = !allowed;
            dashboardButton.textContent = allowed
                ? "CONTINUE TO DASHBOARD"
                : "DASHBOARD ACCESS DENIED";
        }

        showScreen("accessScreen");

    } catch (error) {
        showMessage("voiceMessage", error.message);
    }
}


// ========================================
// OPEN EXISTING DASHBOARD
// ========================================

function openDashboard() {
    const decision = getDecisionAccess(accessDecision);

    if (!accessDecision || decision !== "ALLOW") {
        alert("Access denied by AACE. Dashboard cannot be opened.");
        return;
    }

    document.getElementById("dashboardUser").textContent =
        currentUsername.toUpperCase();

    showScreen("appShell");

    loadDashboard();
}


// ========================================
// EXISTING LIVE DASHBOARD
// ========================================

async function loadDashboard() {
    try {
        const response = await fetch(`${API}/dashboard`);

        if (!response.ok) {
            throw new Error("Backend connection failed.");
        }

        const data = await response.json();

        document.getElementById("totalEvents").textContent =
            data.total_events ?? 0;

        document.getElementById("activeConnections").textContent =
            data.active_connections ?? 0;

        document.getElementById("alerts").textContent =
            data.alerts ?? 0;

        document.getElementById("blocked").textContent =
            data.blocked ?? 0;

        const table = document.getElementById("eventTable");
        const events = data.events || [];

        if (events.length === 0) {
            table.innerHTML = `
                <tr>
                    <td colspan="8">No security events received yet.</td>
                </tr>
            `;
            return;
        }

        table.replaceChildren();

        events.forEach(event => {
            const row = document.createElement("tr");

            const values = [
                event.username,
                event.device,
                event.os,
                event.risk_score,
                event.access || event.action,
                event.verification_required ? "Required" : "No",
                event.reason || event.access_reason || "N/A",
                event.time
                    ? new Date(event.time).toLocaleString()
                    : "N/A"
            ];

            values.forEach((value, index) => {
                const cell = document.createElement("td");

                cell.textContent = value ?? "N/A";

                if (index === 3) {
                    cell.style.fontWeight = "bold";

                    cell.style.color =
                        Number(value) >= 75 ? "#ef4444" :
                        Number(value) >= 50 ? "#f59e0b" :
                        "#22c55e";
                }

                if (index === 4) {
                    cell.style.fontWeight = "bold";

                    cell.style.color =
                        value === "BLOCK" ? "#ef4444" :
                        value === "ALLOW" ? "#22c55e" :
                        "#f59e0b";
                }

                row.appendChild(cell);
            });

            table.appendChild(row);
        });

    } catch (error) {
        console.error("Dashboard error:", error);
    }
}


// ========================================
// EXISTING THREAT MEMORY & INSIGHTS
// ========================================

async function loadThreatInsights() {
    const username = document.getElementById(
        "threatUsername"
    ).value.trim();

    const message = document.getElementById("threatMessage");

    if (!username) {
        message.textContent = "Please enter a username.";
        return;
    }

    const button = document.getElementById("analyzeThreatBtn");

    button.disabled = true;
    button.textContent = "ANALYZING...";

    message.textContent = "Analyzing previous security events...";

    try {
        const response = await fetch(
            `${API}/threat-insights/${encodeURIComponent(username)}`
        );

        const data = await readResponse(response);

        document.getElementById("threatTotalEvents").textContent =
            data.total_events ?? 0;

        document.getElementById("suspiciousEvents").textContent =
            data.suspicious_events ?? 0;

        document.getElementById("repeatedThreat").textContent =
            data.repeated_threat ? "DETECTED" : "NOT DETECTED";

        document.getElementById("latestRiskScore").textContent =
            data.latest_risk_score ?? "--";

        document.getElementById("riskTrend").textContent =
            data.risk_trend ?? "NO_DATA";

        document.getElementById("repeatedDevices").textContent =
            data.repeated_devices?.join(", ") || "None";

        document.getElementById("threatAnalysis").textContent =
            data.message || "No additional analysis.";

        message.textContent = "Analysis completed successfully.";

        document.getElementById("repeatedThreat").style.color =
            data.repeated_threat ? "#ef4444" : "#22c55e";

    } catch (error) {
        message.textContent = "Error: " + error.message;

    } finally {
        button.disabled = false;
        button.textContent = "ANALYZE THREATS";
    }
}


// ========================================
// INITIALIZE SENTINEL-X
// ========================================

showScreen("loginScreen");


// ========================================
// AUTO REFRESH EXISTING DASHBOARD
// ========================================

setInterval(() => {
    const shell = document.getElementById("appShell");

    if (shell && shell.style.display !== "none") {
        loadDashboard();
    }
}, 3000);
