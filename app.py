from flask import Flask, request, render_template
import numpy as np
import warnings
import pickle
from urllib.parse import urlparse

warnings.filterwarnings('ignore')

from feature import FeatureExtraction

# Load model
with open("model.pkl", "rb") as file:
    model = pickle.load(file)

app = Flask(__name__)

# ✅ Trusted domains (whitelist)
TRUSTED = ["google.com", "microsoft.com", "facebook.com", "amazon.com"]


# 🔥 Improved fake domain detection
def detect_fake_brand(url):
    if not url.startswith("http"):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower().replace("www.", "")

    parts = domain.split(".")

    if len(parts) >= 2:
        real_domain = parts[-2] + "." + parts[-1]
    else:
        real_domain = domain

    for trusted in TRUSTED:
        brand = trusted.split(".")[0]

        if brand in domain and real_domain != trusted:
            return brand

    return None


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        try:
            url = request.form["url"]

            # Normalize URL
            if not url.startswith("http"):
                url = "http://" + url

            parsed = urlparse(url)
            domain = parsed.netloc.lower().replace("www.", "")

            # =========================
            # ✅ TRUSTED WHITELIST (FIXED POSITION)
            # =========================
            if domain in TRUSTED:
                return render_template(
                    "index.html",
                    result="🟢 Safe Website (Trusted domain)",
                    url=url
                )

            # =========================
            # 🚨 RULE-BASED DETECTION
            # =========================

            # Fake brand detection
            fake_brand = detect_fake_brand(url)
            if fake_brand:
                return render_template(
                    "index.html",
                    result=f"🔴 Phishing Website (Fake '{fake_brand}' domain detected!)",
                    url=url
                )

            # @ symbol attack
            if "@" in url:
                return render_template(
                    "index.html",
                    result="🔴 Phishing Website (@ symbol detected)",
                    url=url
                )

            # Too many subdomains
            if len(domain.split(".")) > 3:
                return render_template(
                    "index.html",
                    result="🔴 Phishing Website (Too many subdomains)",
                    url=url
                )

            # Suspicious keywords
            if any(word in domain for word in ["login", "verify", "secure", "update"]):
                return render_template(
                    "index.html",
                    result="🟡 Suspicious Website (keyword detected)",
                    url=url
                )

            # =========================
            # 🤖 ML PREDICTION
            # =========================

            obj = FeatureExtraction(url)
            features = obj.getFeaturesList()

            if len(features) != 30:
                return render_template(
                    "index.html",
                    result="❌ Feature extraction failed",
                    url=url
                )

            x = np.array(features).reshape(1, -1)

            probs = model.predict_proba(x)[0]
            classes = model.classes_

            phishing_prob = probs[list(classes).index(-1)]
            safe_prob = probs[list(classes).index(1)]

            # =========================
            # 🎯 FINAL DECISION
            # =========================

            if safe_prob > 0.85:
                result = f"🟢 Safe Website ({safe_prob*100:.2f}%)"
            elif safe_prob > 0.60:
                result = f"🟡 Suspicious Website ({safe_prob*100:.2f}%)"
            else:
                result = f"🔴 Phishing Website ({phishing_prob*100:.2f}%)"

            return render_template(
                "index.html",
                result=result,
                url=url
            )

        except Exception as e:
            return render_template(
                "index.html",
                result=f"❌ Error: {str(e)}",
                url=""
            )

    return render_template("index.html", result=None)


if __name__ == "__main__":
    app.run(debug=True)