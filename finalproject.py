import socket
import requests
class Login:
    """
    Simple Authorization using Username and Password.
    """

    def __init__(self):
        self.__username = "admin"
        self.__password = "1234"

    def authenticate(self):
        print("=" * 45)
        print("        LOGIN")
        print("=" * 45)

        username = input("Enter Username : ")
        password = input("Enter Password : ")

        if username == self.__username and password == self.__password:
            print("\nLogin Successful!\n")
            return True
        else:
            print("\nInvalid Username or Password!")
            return False


class URLSecurityChecker:
    """
    Checks if a URL looks SAFE, SUSPICIOUS, or like PHISHING.
    OOP Concept used: ENCAPSULATION
    (url and score are kept private inside this class using __ )
    """

    def __init__(self, url):
        self.__url = url                 # private attribute
        self.__score = 0                 # private attribute
        self.__keywords = ["login", "verify", "secure", "update", "account"]

    def check_https(self):
        if not self.__url.startswith("https://"):
            self.__score += 20

    def check_length(self):
        if len(self.__url) > 50:
            self.__score += 10

    def check_keywords(self):
        for word in self.__keywords:
            if word in self.__url.lower():
                self.__score += 15

    def get_score(self):
        return self.__score

    def get_verdict(self):
        self.check_https()
        self.check_length()
        self.check_keywords()
        score = self.get_score()

        if score <= 30:
            return "SAFE WEBSITE"
        elif score <= 60:
            return "SUSPICIOUS WEBSITE"
        else:
            return "PHISHING WEBSITE"


class DomainResolver:
    """
    Finds the Domain Name and IP Address of a URL.
    """

    def __init__(self, url):
        self.__url = url

    def get_domain(self):
        domain = self.__url.replace("https://", "")
        domain = domain.replace("http://", "")
        domain = domain.split("/")[0]
        return domain

    def get_ip(self):
        domain = self.get_domain()
        try:
            ip = socket.gethostbyname(domain)
            return domain, ip
        except:
            return domain, "Invalid Domain"


class WebsiteStatusChecker:
    """
    Checks whether a website is active (online) or not.
    """

    def __init__(self, url):
        self.__url = url

    def check_status(self):
        try:
            r = requests.get(self.__url, timeout=5)
            if r.status_code == 200:
                return r.status_code, "Website Active"
            else:
                return r.status_code, "Website Not Active"
        except:
            return None, "Invalid URL"


class WebsiteAnalyzer:
    """
    MAIN class that brings everything together.
    OOP Concept used: COMPOSITION
    (this class 'has' objects of the other 3 classes instead of
    copy-pasting their code again — this is called "has-a" relationship)
    """

    def __init__(self, url):
        self.url = url
        self.security_checker = URLSecurityChecker(url)
        self.domain_resolver = DomainResolver(url)
        self.status_checker = WebsiteStatusChecker(url)

    def analyze(self):
        print("=" * 45)
        print("        WEBSITE THREAT ANALYSIS REPORT")
        print("=" * 45)
        print("URL Entered   :", self.url)

        # 1. Security Score Check
        verdict = self.security_checker.get_verdict()
        print("Threat Score  :", self.security_checker.get_score())
        print("Security Verdict :", verdict)

        # 2. Domain & IP Check
        domain, ip = self.domain_resolver.get_ip()
        print("Domain Name   :", domain)
        print("IP Address    :", ip)

        # 3. Live Status Check
        code, status = self.status_checker.check_status()
        print("Status Code   :", code)
        print("Website Status:", status)
        print("=" * 45)


## ---------------- MAIN PROGRAM ----------------
if __name__ == "__main__":

    login = Login()

    if login.authenticate():

        entered_url = input("Enter URL: ")

        analyzer = WebsiteAnalyzer(entered_url)
        analyzer.analyze()

    else:
        print("Access Denied!")