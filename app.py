from flask import Flask, request, render_template
import numpy as np
import warnings
import pickle
from urllib.parse import urlparse
import socket
import requests
import os
from dotenv import load_dotenv   # 🔥 NEW

warnings.filterwarnings('ignore')

from feature import FeatureExtraction

# 🔥 LOAD ENV FILE
load_dotenv()

# Load model
with open("model.pkl", "rb") as file:
    model = pickle.load(file)

app = Flask(__name__)

# =========================
# CONFIG
# =========================
TRUSTED = ["google.com", "microsoft.com", "facebook.com", "amazon.com"]
SUSPICIOUS_TLDS = [".xyz", ".ru", ".tk", ".ml", ".ga"]
HIGH_RISK_COUNTRIES = ["Russia", "China", "North Korea"]

# =========================
# 🌍 IP + LOCATION
# =========================
def get_ip_info(domain):
    try:
        ip = socket.gethostbyname(domain)

        res = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        data = res.json() if res.status_code == 200 else {}

        return {
            "ip": ip,
            "country": data.get("country", "Unknown"),
            "city": data.get("city", "Unknown"),
            "isp": data.get("isp", "Unknown")
        }

    except Exception as e:
        print("IP ERROR:", e)
        return {
            "ip": "Unknown",
            "country": "Unknown",
            "city": "Unknown",
            "isp": "Unknown"
        }

# =========================
# 📞 PHONE ANALYZER
# =========================
def get_phone_info(number):
    try:
        API_KEY = os.getenv("API_KEY")

        if not API_KEY:
            print("❌ API KEY NOT FOUND")
            return {
                "country": "Missing API Key",
                "carrier": "Missing API Key",
                "line_type": "Missing API Key",
                "valid": False
            }

        url = f"https://api.apilayer.com/number_verification/validate?number={number}"

        headers = {
            "apikey": API_KEY
        }

        response = requests.get(url, headers=headers, timeout=5)
        data = response.json()

        print("PHONE DATA:", data)

        # 🔥 HANDLE API ERROR RESPONSE
        if "message" in data:
            print("API ERROR:", data["message"])
            return {
                "country": "API Error",
                "carrier": "API Error",
                "line_type": "API Error",
                "valid": False
            }

        return {
            "country": data.get("country_name", "Unknown"),
            "carrier": data.get("carrier", "Unknown"),
            "line_type": data.get("line_type", "Unknown"),
            "valid": data.get("valid", False)
        }

    except Exception as e:
        print("PHONE ERROR:", e)
        return {
            "country": "Unknown",
            "carrier": "Unknown",
            "line_type": "Unknown",
            "valid": False
        }

def phone_risk_analysis(info):
    reasons = []
    score = 0

    if not info["valid"]:
        reasons.append("Invalid or unverifiable number")
        score += 40

    if info["line_type"] == "voip":
        reasons.append("VoIP number (used in scams)")
        score += 30

    if info["carrier"] in ["Unknown", None, "", "API Error"]:
        reasons.append("Unknown or hidden carrier")
        score += 15

    if info["country"] not in ["India", "Unknown"]:
        reasons.append("Foreign number")
        score += 15

    if not reasons:
        reasons.append("No major threats detected")

    score = min(score, 100)

    return score, reasons

# =========================
# 🔥 URL LOGIC
# =========================
def normalize_domain(domain):
    replacements = {"0": "o", "1": "l", "@": "a", "$": "s"}
    for k, v in replacements.items():
        domain = domain.replace(k, v)
    return domain

def detect_fake_brand(domain):
    parts = domain.split(".")
    real_domain = ".".join(parts[-2:]) if len(parts) >= 2 else domain
    normalized = normalize_domain(domain)

    for trusted in TRUSTED:
        brand = trusted.split(".")[0]

        if brand in domain and real_domain != trusted:
            return f"Fake brand misuse: {brand}"

        if brand in normalized and brand not in domain:
            return f"Homoglyph attack detected (looks like {brand})"

    return None

def is_typosquatting(domain):
    for trusted in TRUSTED:
        brand = trusted.split(".")[0]

        if abs(len(domain) - len(brand)) <= 2:
            matches = sum(1 for a, b in zip(domain, brand) if a == b)
            if matches >= len(brand) - 1:
                return f"Possible typosquatting of {brand}"

    return None

# =========================
# 🌐 URL ROUTE
# =========================
@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        try:
            url = request.form["url"]

            if not url.startswith("http"):
                url = "http://" + url

            parsed = urlparse(url)
            domain = parsed.netloc.lower().replace("www.", "").split(":")[0]

            reasons = []
            risk_score = 0

            ip_info = get_ip_info(domain)

            if domain in TRUSTED:
                return render_template("index.html",
                    result="🟢 Safe Website (Trusted domain)",
                    url=url,
                    reasons=[],
                    ip_info=ip_info,
                    risk_score=0
                )

            fake = detect_fake_brand(domain)
            if fake:
                reasons.append(fake)
                risk_score += 40

            typo = is_typosquatting(domain)
            if typo:
                reasons.append(typo)
                risk_score += 25

            if "@" in url:
                reasons.append("Contains @ symbol")
                risk_score += 20

            if len(domain.split(".")) > 3:
                reasons.append("Too many subdomains")
                risk_score += 20

            if any(word in domain for word in ["login","verify","secure","update"]):
                reasons.append("Suspicious keyword detected")
                risk_score += 15

            if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
                reasons.append("Suspicious TLD")
                risk_score += 15

            if not url.startswith("https"):
                reasons.append("Not using HTTPS")
                risk_score += 10

            if ip_info["country"] in HIGH_RISK_COUNTRIES:
                reasons.append("High-risk hosting country")
                risk_score += 20

            obj = FeatureExtraction(url)
            features = obj.getFeaturesList()

            if len(features) != 30:
                return render_template("index.html",
                    result="❌ Feature extraction failed",
                    url=url,
                    reasons=[],
                    ip_info=ip_info,
                    risk_score=0
                )

            x = np.array(features).reshape(1, -1)
            probs = model.predict_proba(x)[0]
            classes = model.classes_

            safe_prob = probs[list(classes).index(1)]

            if safe_prob < 0.6:
                reasons.append("ML detected phishing")
                risk_score += 30
            elif safe_prob < 0.85:
                reasons.append("ML indicates suspicious behavior")
                risk_score += 15

            risk_score = min(risk_score, 100)

            if not reasons:
                reasons.append("No major threats detected")

            if risk_score >= 70:
                result = f"🔴 High Risk Phishing ({risk_score}%)"
            elif risk_score >= 40:
                result = f"🟡 Suspicious Website ({risk_score}%)"
            else:
                result = f"🟢 Likely Safe ({safe_prob*100:.2f}%)"

            return render_template("index.html",
                result=result,
                url=url,
                reasons=reasons,
                ip_info=ip_info,
                risk_score=risk_score
            )

        except Exception as e:
            print("ERROR:", e)
            return render_template("index.html",
                result=f"❌ Error: {str(e)}",
                url="",
                reasons=[],
                ip_info=None,
                risk_score=0
            )

    return render_template("index.html", result=None, reasons=[], ip_info=None, risk_score=0)

# =========================
# 📞 PHONE ROUTE
# =========================
@app.route("/phone", methods=["GET", "POST"])
def phone():
    if request.method == "POST":
        number = request.form["number"]

        info = get_phone_info(number)
        score, reasons = phone_risk_analysis(info)

        if score >= 60:
            result = f"🔴 High Risk ({score}%)"
        elif score >= 30:
            result = f"🟡 Suspicious ({score}%)"
        else:
            result = f"🟢 Likely Safe ({score}%)"

        return render_template("phone.html",
            number=number,
            info=info,
            result=result,
            reasons=reasons,
            risk_score=score
        )

    return render_template("phone.html")

# =========================
# RUN
# =========================
if __name__ == "__main__":
    app.run(debug=True)