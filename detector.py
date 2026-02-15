# detector.py - Original Rule-Based Detector
class SimplePhishingDetector:
    def __init__(self):
        # Common phishing keywords
        self.phishing_keywords = [
            'urgent', 'verify your account', 'password expired',
            'suspicious activity', 'click here', 'limited time',
            'account suspended', 'win', 'prize', 'free', 'bank',
            'paypal', 'amazon', 'microsoft', 'irs', 'tax',
            'security alert', 'unauthorized access', 'login',
            'update', 'confirm', 'billing', 'invoice'
        ]
        
        # Suspicious URL patterns
        self.suspicious_domains = [
            'account-verify', 'security-update', 'login-secure',
            'verify-user', 'secure-check', 'bank-login',
            'paypal-secure', 'amazon-update', 'microsoft-verify'
        ]
    
    def check_email(self, text):
        """Check email content for phishing indicators"""
        text_lower = text.lower()
        
        # Count phishing keywords
        score = 0
        found_keywords = []
        
        for keyword in self.phishing_keywords:
            if keyword in text_lower:
                score += 1
                found_keywords.append(keyword)
        
        # Check for urgency words
        urgency_words = ['immediately', 'asap', 'right now', 'urgent', 'now']
        for word in urgency_words:
            if word in text_lower:
                score += 2
        
        # Check for links
        if 'http://' in text_lower or 'https://' in text_lower:
            score += 1
        
        # Check for personal info requests
        personal_info = ['password', 'ssn', 'social security', 'credit card', 'bank account']
        for info in personal_info:
            if info in text_lower:
                score += 2
        
        # Determine result
        if score >= 4:
            return {
                'is_phishing': True,
                'score': score,
                'reasons': found_keywords,
                'message': 'High probability of phishing - multiple indicators detected',
                'risk_level': 'High',
                'detector_type': 'Rule-based'
            }
        elif score >= 2:
            return {
                'is_phishing': False,
                'score': score,
                'reasons': found_keywords,
                'message': 'Suspicious elements found, proceed with caution',
                'risk_level': 'Medium',
                'detector_type': 'Rule-based'
            }
        else:
            return {
                'is_phishing': False,
                'score': score,
                'reasons': [],
                'message': 'Appears legitimate',
                'risk_level': 'Low',
                'detector_type': 'Rule-based'
            }
    
    def check_url(self, url):
        """Check URL for phishing indicators"""
        url_lower = url.lower()
        
        suspicious_signs = []
        score = 0
        
        # Check for IP address instead of domain
        import re
        ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
        if re.search(ip_pattern, url):
            suspicious_signs.append("Uses IP address instead of domain name")
            score += 2
        
        # Check for @ symbol (common in deceptive URLs)
        if '@' in url:
            suspicious_signs.append("Contains '@' symbol (deceptive URL)")
            score += 2
        
        # Check for suspicious domains
        for domain in self.suspicious_domains:
            if domain in url_lower:
                suspicious_signs.append(f"Suspicious domain pattern: {domain}")
                score += 1
        
        # Check URL length
        if len(url) > 75:
            suspicious_signs.append("Unusually long URL")
            score += 1
        
        # Check for https (legitimate sites usually use https)
        if not url_lower.startswith('https'):
            suspicious_signs.append("Not using HTTPS (insecure)")
            score += 1
        
        # Check for multiple subdomains
        if url_lower.count('.') > 3:
            suspicious_signs.append("Multiple subdomains")
            score += 1
        
        # Check for hexadecimal or encoded characters
        if '%' in url:
            suspicious_signs.append("Contains encoded characters")
            score += 1
        
        # Determine result
        if score >= 3:
            return {
                'is_phishing': True,
                'score': score,
                'signs': suspicious_signs,
                'message': 'High probability of phishing URL',
                'risk_level': 'High',
                'detector_type': 'Rule-based'
            }
        elif score >= 1:
            return {
                'is_phishing': False,
                'score': score,
                'signs': suspicious_signs,
                'message': 'Some suspicious signs, proceed with caution',
                'risk_level': 'Medium',
                'detector_type': 'Rule-based'
            }
        else:
            return {
                'is_phishing': False,
                'score': score,
                'signs': [],
                'message': 'URL appears legitimate',
                'risk_level': 'Low',
                'detector_type': 'Rule-based'
            }