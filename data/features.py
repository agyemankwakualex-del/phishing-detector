import re
import numpy as np
from urllib.parse import urlparse
import tldextract  # You'll need to install: pip install tldextract

class FeatureExtractor:
    def __init__(self):
        # Phishing keywords
        self.phishing_keywords = [
            'urgent', 'verify', 'account', 'security', 'update',
            'password', 'login', 'suspended', 'winner', 'prize',
            'free', 'limited', 'click', 'here', 'immediately',
            'confirm', 'billing', 'invoice', 'payment', 'renew'
        ]
        
        # Suspicious TLDs
        self.suspicious_tlds = ['.xyz', '.top', '.club', '.info', '.online']
    
    def extract_email_features(self, text):
        """Extract features from email text"""
        text_lower = text.lower()
        features = {}
        
        # 1. Presence of phishing keywords
        keyword_count = 0
        for keyword in self.phishing_keywords:
            if keyword in text_lower:
                keyword_count += 1
        features['keyword_count'] = keyword_count
        
        # 2. Count of urgency words
        urgency_words = ['urgent', 'immediately', 'asap', 'now', 'hurry']
        features['urgency_count'] = sum(1 for word in urgency_words if word in text_lower)
        
        # 3. Presence of links
        url_pattern = r'https?://\S+'
        urls = re.findall(url_pattern, text)
        features['has_url'] = 1 if urls else 0
        features['url_count'] = len(urls)
        
        # 4. Length of email
        features['email_length'] = len(text)
        
        # 5. Number of special characters
        special_chars = ['!', '$', '%', '&', '*']
        features['special_char_count'] = sum(text.count(char) for char in special_chars)
        
        # 6. Question marks count (phishing often asks for info)
        features['question_count'] = text.count('?')
        
        # 7. Presence of personal greeting (legitimate emails often have names)
        personal_greetings = ['hi', 'hello', 'dear', 'mr.', 'ms.']
        features['has_personal_greeting'] = 1 if any(greet in text_lower[:50] for greet in personal_greetings) else 0
        
        return features
    
    def extract_url_features(self, url):
        """Extract features from URL"""
        features = {}
        
        try:
            # Parse URL
            parsed = urlparse(url)
            extracted = tldextract.extract(url)
            
            # 1. URL length
            features['url_length'] = len(url)
            
            # 2. Number of dots
            features['dot_count'] = url.count('.')
            
            # 3. Number of hyphens
            features['hyphen_count'] = url.count('-')
            
            # 4. Number of @ symbols
            features['at_count'] = url.count('@')
            
            # 5. Uses IP address
            ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
            features['has_ip'] = 1 if re.search(ip_pattern, url) else 0
            
            # 6. Uses HTTPS
            features['has_https'] = 1 if url.startswith('https') else 0
            
            # 7. Domain length
            features['domain_length'] = len(extracted.domain)
            
            # 8. Suspicious TLD
            features['suspicious_tld'] = 1 if any(tld in extracted.suffix for tld in self.suspicious_tlds) else 0
            
            # 9. Subdomain count
            features['subdomain_count'] = extracted.subdomain.count('.') + 1 if extracted.subdomain else 0
            
            # 10. Contains common phishing words
            phishing_words = ['login', 'secure', 'account', 'verify', 'bank']
            features['phishing_words_in_url'] = sum(1 for word in phishing_words if word in url.lower())
            
        except:
            # If URL parsing fails, return default features
            for key in ['url_length', 'dot_count', 'hyphen_count', 'at_count', 
                       'has_ip', 'has_https', 'domain_length', 'suspicious_tld',
                       'subdomain_count', 'phishing_words_in_url']:
                features[key] = 0
        
        return features
    
    def get_feature_names(self, feature_type='email'):
        """Get list of feature names"""
        if feature_type == 'email':
            return ['keyword_count', 'urgency_count', 'has_url', 'url_count',
                   'email_length', 'special_char_count', 'question_count',
                   'has_personal_greeting']
        else:  # URL
            return ['url_length', 'dot_count', 'hyphen_count', 'at_count',
                   'has_ip', 'has_https', 'domain_length', 'suspicious_tld',
                   'subdomain_count', 'phishing_words_in_url']