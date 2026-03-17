import ipaddress
import re
from urllib.parse import urlparse

class FeatureExtraction:
    def __init__(self, url):
        self.url = url
        self.features = []

        # ⚡ FAST MODE (NO NETWORK CALLS)
        self.response = None
        self.soup = None
        self.whois_response = None

        try:
            self.urlparse = urlparse(url)
            self.domain = self.urlparse.netloc.replace("www.", "")
        except:
            self.domain = ""

        self.extract_features()

    def extract_features(self):
        self.features = [
            self.UsingIp(),
            self.longUrl(),
            self.shortUrl(),
            self.symbol(),
            self.redirecting(),
            self.prefixSuffix(),
            self.SubDomains(),
            self.Https(),
            self.DomainRegLen(),
            self.Favicon(),
            self.NonStdPort(),
            self.HTTPSDomainURL(),
            self.RequestURL(),
            self.AnchorURL(),
            self.LinksInScriptTags(),
            self.ServerFormHandler(),
            self.InfoEmail(),
            self.AbnormalURL(),
            self.WebsiteForwarding(),
            self.StatusBarCust(),
            self.DisableRightClick(),
            self.UsingPopupWindow(),
            self.IframeRedirection(),
            self.AgeofDomain(),
            self.SuspiciousDomain(),
            self.HttpsInPath(),
            self.VeryLongURL(),
            self.CountDigits(),
            self.SuspiciousWords(),
            self.DomainWithNumbers()
        ]

    # ---------- CORE FEATURES ----------

    def UsingIp(self):
        try:
            ipaddress.ip_address(self.url)
            return -1
        except:
            return 1

    def longUrl(self):
        l = len(self.url)
        if l < 54: return 1
        elif l <= 75: return 0
        return -1

    def shortUrl(self):
        return -1 if re.search(r"bit\.ly|tinyurl|goo\.gl|ow\.ly", self.url) else 1

    def symbol(self):
        return -1 if "@" in self.url else 1

    def redirecting(self):
        return -1 if self.url.rfind("//") > 6 else 1

    def prefixSuffix(self):
        return -1 if "-" in self.domain else 1

    def SubDomains(self):
        dots = self.domain.count(".")
        if dots == 1: return 1
        elif dots == 2: return 0
        return -1

    def Https(self):
        return 1 if self.urlparse.scheme == "https" else -1

    def DomainRegLen(self):
        return -1  # ⚡ removed WHOIS dependency

    def Favicon(self):
        return -1  # ⚡ no HTML parsing

    def NonStdPort(self):
        return -1 if ":" in self.domain else 1

    def HTTPSDomainURL(self):
        return -1 if "https" in self.domain else 1

    def RequestURL(self):
        return -1  # ⚡ disabled

    def AnchorURL(self):
        return -1  # ⚡ disabled

    def LinksInScriptTags(self):
        return -1  # ⚡ disabled

    def ServerFormHandler(self):
        return -1  # ⚡ disabled

    def InfoEmail(self):
        return 1

    def AbnormalURL(self):
        return 1

    def WebsiteForwarding(self):
        return -1

    def StatusBarCust(self):
        return -1

    def DisableRightClick(self):
        return -1

    def UsingPopupWindow(self):
        return -1

    def IframeRedirection(self):
        return -1

    def AgeofDomain(self):
        return -1  # ⚡ removed WHOIS dependency

    # ---------- 🔥 SMART FEATURE ----------

    def SuspiciousDomain(self):
        trusted = ["google.com", "microsoft.com", "facebook.com", "amazon.com"]

        for brand in trusted:
            if brand in self.url and not self.domain.endswith(brand):
                return -1
        return 1

    # ---------- EXTRA FEATURES ----------

    def HttpsInPath(self):
        return -1 if "https" in self.urlparse.path else 1

    def VeryLongURL(self):
        return -1 if len(self.url) > 100 else 1

    def CountDigits(self):
        digits = sum(c.isdigit() for c in self.url)
        return -1 if digits > 5 else 1

    def SuspiciousWords(self):
        words = ["login", "secure", "account", "update", "verify"]
        return -1 if any(w in self.url.lower() for w in words) else 1

    def DomainWithNumbers(self):
        return -1 if any(c.isdigit() for c in self.domain) else 1

    def getFeaturesList(self):
        return self.features