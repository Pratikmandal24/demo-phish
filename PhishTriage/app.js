
// ==========================================
// PhishTriage - Team CyberShadows
// Frontend JavaScript
// ==========================================

// 1. Connect HTML elements

const inputType = document.getElementById("inputType");
const message = document.getElementById("message");

const analyzeBtn = document.getElementById("analyzeBtn");
const clearBtn = document.getElementById("clearBtn");
const saveBtn = document.getElementById("saveBtn");

const riskScore = document.getElementById("riskScore");
const riskBar = document.getElementById("riskBar");
const verdict = document.getElementById("verdict");
const threatList = document.getElementById("threatList");
const recommendation = document.getElementById("recommendation");
const reviewQueue = document.getElementById("reviewQueue");

let currentResult = null;

const STORAGE_KEY = "phishTriageQueue";


// 2. Temporary phishing detection engine

function analyzeContent(text, type) {

    let score = 0;
    let threats = [];

    const rules = [
        {
            pattern: /\b(urgent|immediately|act now|final warning)\b/i,
            points: 20,
            reason: "Urgent or threatening language detected."
        },
        {
            pattern: /\b(bank details changed|new bank account|updated bank details)\b/i,
            points: 30,
            reason: "Possible fraudulent change of bank details."
        },
        {
            pattern: /\b(overdue|wire transfer|payment required)\b/i,
            points: 20,
            reason: "Suspicious payment-related language detected."
        },
        {
            pattern: /\b(password|otp|verify your account|login credentials)\b/i,
            points: 25,
            reason: "Possible request for sensitive information."
        },
        {
           pattern: /https?:\/\/\S{100,}/i,
           points: 10,
           reason: "Unusually long URL detected."
        },
        {
            pattern: /\b(account suspended|account blocked|account terminated)\b/i,
            points: 20,
            reason: "Account suspension threat detected."
        },
        {
            pattern: /http:\/\//i,
            points: 15,
            reason: "A link uses unencrypted HTTP."
        },
        {
            pattern: /\b(?:bit\.ly|tinyurl\.com|t\.co)\//i,
            points: 15,
            reason: "A shortened URL may hide its destination."
        },
        {
            pattern: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?=[:/?#\s]|$)/i,
            points: 25,
            reason: "A URL uses an IP address instead of a domain."
        }
    ];

    rules.forEach(function(rule) {
        if (rule.pattern.test(text)) {
            score += rule.points;
            threats.push(rule.reason);
        }
    });

    // Limit score to 100

    score = Math.min(score, 100);

    let resultVerdict;
    let riskClass;
    let advice;

    if (score >= 60) {

        resultVerdict = "High Risk";
        riskClass = "danger";

        advice = type === "invoice"
            ? "Do not make payment. Verify the supplier and bank details through a trusted contact."
            : "Do not click links or share sensitive information. Verify the sender independently.";

    } else if (score >= 30) {

        resultVerdict = "Needs Review";
        riskClass = "warning";

        advice = "Review the sender, payment details and message carefully before taking action.";

    } else {

        resultVerdict = "Safe";
        riskClass = "safe";

        advice = "Few or no suspicious indicators detected. This does not guarantee the content is safe.";
    }

    if (threats.length === 0) {
        threats.push("No known suspicious patterns detected.");
    }

    return {
        score: score,
        verdict: resultVerdict,
        riskClass: riskClass,
        threats: threats,
        advice: advice
    };
}


// 3. Display analysis results

function displayResult(result) {

    riskScore.textContent = result.score + " / 100";
    riskBar.value = result.score;
    verdict.textContent = result.verdict;

    // Remove previous risk colors

    [riskScore, riskBar, verdict].forEach(function(element) {
        element.classList.remove("safe", "warning", "danger");
        element.classList.add(result.riskClass);
    });

    // Display detected threats safely

    threatList.replaceChildren();

    result.threats.forEach(function(threat) {

        const li = document.createElement("li");

        li.textContent = threat;

        threatList.appendChild(li);
    });

    recommendation.textContent = result.advice;

    // Only flagged items can be saved

    saveBtn.disabled = result.score < 30;
}


// 4. Analyze button functionality

analyzeBtn.addEventListener("click", function() {

    const text = message.value.trim();
    const type = inputType.value;

    if (text === "") {
        alert("Please enter suspicious content first.");
        message.focus();
        return;
    }

    const result = analyzeContent(text, type);

    currentResult = {
        ...result,
        content: text,
        type: type
    };

    displayResult(result);
});


// 5. Reset analysis results

function resetResults() {

    currentResult = null;

    riskScore.textContent = "-- / 100";
    riskBar.value = 0;

    verdict.textContent = "Awaiting analysis";

    [riskScore, riskBar, verdict].forEach(function(element) {
        element.classList.remove("safe", "warning", "danger");
    });

    threatList.replaceChildren();

    const li = document.createElement("li");
    li.textContent = "No analysis performed yet.";
    threatList.appendChild(li);

    recommendation.textContent =
        "Analyze content to receive safety guidance.";

    saveBtn.disabled = true;
}


// 6. Clear button

clearBtn.addEventListener("click", function() {

    message.value = "";

    resetResults();

    message.focus();
});


// Reset old results when input changes

message.addEventListener("input", resetResults);

inputType.addEventListener("change", resetResults);


// 7. Mask common sensitive information

function maskSensitiveData(text) {

    return text

        // Mask email addresses
        .replace(
            /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi,
            "[EMAIL MASKED]"
        )

        // Mask URLs
        .replace(
            /https?:\/\/[^\s<>"']+/gi,
            "[URL MASKED]"
        )

        // Mask common account number formats
        .replace(
            /(?:\b\d[ -]?){7,18}\d\b/g,
            "[NUMBER MASKED]"
        )

        // Mask common phone number formats
        .replace(
            /(?:\+?\d[\d\s().-]{7,}\d)/g,
            "[PHONE MASKED]"
        );
}


// 8. Read local review queue

function getQueue() {

    const stored = localStorage.getItem(STORAGE_KEY);

    if (!stored) {
        return [];
    }

    const parsed = JSON.parse(stored);

    if (!Array.isArray(parsed)) {
        throw new Error("Invalid review queue.");
    }

    return parsed;
}


// 9. Save flagged item

saveBtn.addEventListener("click", function() {

    if (!currentResult || currentResult.score < 30) {
        return;
    }

    try {

        const queue = getQueue();

        const item = {
            id: Date.now(),
            type: currentResult.type,
            score: currentResult.score,
            verdict: currentResult.verdict,

            // Store only masked content
            content: maskSensitiveData(
                currentResult.content
            ).slice(0, 300),

            date: new Date().toLocaleString()
        };

        queue.unshift(item);

        localStorage.setItem(
            STORAGE_KEY,
            JSON.stringify(queue)
        );

        displayQueue();

        saveBtn.disabled = true;

        alert("Masked item added to the review queue.");

    } catch (error) {

        alert("Unable to save the review queue in this browser.");
    }
});


// 10. Display saved review items

function displayQueue() {

    reviewQueue.replaceChildren();

    try {

        const queue = getQueue();

        if (queue.length === 0) {

            reviewQueue.textContent = "No saved items.";

            return;
        }

        queue.forEach(function(item) {

            const card = document.createElement("div");
            card.className = "review-item";

            const heading = document.createElement("h3");

            heading.textContent =
                item.type.toUpperCase() +
                " | " + item.verdict +
                " | " + item.score + "/100";

            const content = document.createElement("p");

            content.textContent = item.content;

            const date = document.createElement("small");

            date.textContent = item.date;

            const deleteBtn = document.createElement("button");

            deleteBtn.textContent = "Delete";

            deleteBtn.style.background = "#991b1b";
            deleteBtn.style.color = "white";

            deleteBtn.addEventListener("click", function() {
                deleteItem(item.id);
            });

            card.appendChild(heading);
            card.appendChild(content);
            card.appendChild(date);
            card.appendChild(document.createElement("br"));
            card.appendChild(deleteBtn);

            reviewQueue.appendChild(card);
        });

    } catch (error) {

        reviewQueue.textContent =
            "Local storage is unavailable or the queue could not be read.";
    }
}


// 11. Delete review item

function deleteItem(id) {

    try {

        const updatedQueue = getQueue().filter(function(item) {
            return item.id !== id;
        });

        localStorage.setItem(
            STORAGE_KEY,
            JSON.stringify(updatedQueue)
        );

        displayQueue();

    } catch (error) {

        alert("Unable to delete this item.");
    }
}


// 12. Initialize application

message.value = message.value.trim();

resetResults();

displayQueue();

console.log("PhishTriage initialized successfully.");
