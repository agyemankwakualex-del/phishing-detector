# features.py - Enhanced Feature Extraction
import re
import numpy as np
from urllib.parse import urlparse
import tldextract
from datetime import datetime

class FeatureExtractor:
    def __init__(self):
        # Phishing keywords for emails
        self.phishing_keywords = [
            'urgent', 'verify', 'account', 'security', 'update',
            'password', 'login', 'suspended', 'winner', 'prize',
            'free', 'limited', 'click', 'here', 'immediately',
            'confirm', 'billing', 'invoice', 'payment', 'renew',
            'bank', 'paypal', 'amazon', 'apple', 'microsoft',
            'alert', 'warning', 'action required', 'security alert'
        ]
        
        # Suspicious TLDs
        self.suspicious_tlds = [
            '.xyz', '.top', '.club', '.info', '.online', '.biz',
            '.tk', '.ml', '.ga', '.cf', '.click', '.gq', '.pro'
        ]
        
        # Known legitimate domains (for comparison)
        self.legitimate_domains = [
            'google', 'facebook', 'amazon', 'microsoft', 'apple',
            'netflix', 'paypal', 'github', 'stackoverflow', 'linkedin',
            'twitter', 'instagram', 'youtube', 'wikipedia', 'reddit'
        ]
        
        # URL shorteners
        self.url_shorteners = [
            'bit.ly', 'tinyurl', 'goo.gl', 'ow.ly', 'is.gd',
            'buff.ly', 'tiny.cc', 'tr.im', 'cli.gs', 'short.link'
        ]
    
    def extract_email_features(self, text):
        """Extract features from email text"""
        text_lower = text.lower()
        features = {}
        
        # 1. Presence of phishing keywords
        keyword_count = 0
        found_keywords = []
        for keyword in self.phishing_keywords:
            if keyword in text_lower:
                keyword_count += 1
                found_keywords.append(keyword)
        features['keyword_count'] = keyword_count
        
        # 2. Urgency indicators
        urgency_words = ['urgent', 'immediately', 'asap', 'now', 'hurry', 'right now']
        features['urgency_count'] = sum(1 for word in urgency_words if word in text_lower)
        
        # 3. URL presence
        url_pattern = r'https?://\S+|www\.\S+'
        urls = re.findall(url_pattern, text)
        features['has_url'] = 1 if urls else 0
        features['url_count'] = len(urls)
        
        # 4. Text characteristics
        features['email_length'] = len(text)
        features['word_count'] = len(text.split())
        
        # 5. Special characters
        special_chars = ['!', '$', '%', '&', '*', '#', '@']
        features['special_char_count'] = sum(text.count(char) for char in special_chars)
        
        # 6. Question marks (asking for info)
        features['question_count'] = text.count('?')
        
        # 7. Personal greeting (legitimate emails often have names)
        personal_greetings = ['hi', 'hello', 'dear', 'mr.', 'ms.', 'mrs.', 'hey']
        first_100 = text_lower[:100]
        features['has_personal_greeting'] = 1 if any(greet in first_100 for greet in personal_greetings) else 0
        
        # 8. Exclamation marks (urgency)
        features['exclamation_count'] = text.count('!')
        
        # 9. Contains email address
        email_pattern = r'\S+@\S+\.\S+'
        features['contains_email'] = 1 if re.search(email_pattern, text) else 0
        
        # 10. Suspicious phrases
        suspicious_phrases = [
            'verify your account', 'click below', 'password expired',
            'account suspended', 'unusual activity', 'security check'
        ]
        features['suspicious_phrases'] = sum(1 for phrase in suspicious_phrases if phrase in text_lower)
        
        return features
    
    def extract_url_features(self, url):
        """Extract comprehensive features from URL for phishing detection"""
        features = {}
        
        try:
            # Ensure URL has scheme
            original_url = url
            if not url.startswith(('http://', 'https://')):
                url = 'http://' + url
            
            # Parse URL
            parsed = urlparse(url)
            extracted = tldextract.extract(url)
            
            # ============ BASIC URL FEATURES ============
            features['url_length'] = len(url)
            features['domain_length'] = len(extracted.domain)
            features['subdomain_length'] = len(extracted.subdomain)
            features['path_length'] = len(parsed.path)
            features['query_length'] = len(parsed.query)
            
            # ============ CHARACTER COUNTS ============
            features['dot_count'] = url.count('.')
            features['hyphen_count'] = url.count('-')
            features['underscore_count'] = url.count('_')
            features['slash_count'] = url.count('/')
            features['question_count'] = url.count('?')
            features['equal_count'] = url.count('=')
            features['at_count'] = url.count('@')
            features['and_count'] = url.count('&')
            features['percent_count'] = url.count('%')
            
            # ============ SECURITY FEATURES ============
            features['has_https'] = 1 if original_url.startswith('https') else 0
            features['has_http'] = 1 if original_url.startswith('http') else 0
            
            # ============ IP ADDRESS CHECK ============
            ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
            features['has_ip'] = 1 if re.search(ip_pattern, url) else 0
            
            # ============ SUSPICIOUS TLD ============
            tld = extracted.suffix
            features['suspicious_tld'] = 1 if any(tld.endswith(sus_tld) or sus_tld in tld 
                                                  for sus_tld in self.suspicious_tlds) else 0
            
            # ============ SUBDOMAIN ANALYSIS ============
            subdomain = extracted.subdomain
            features['subdomain_count'] = subdomain.count('.') + 1 if subdomain else 0
            features['has_subdomain'] = 1 if subdomain else 0
            features['long_subdomain'] = 1 if len(subdomain) > 15 else 0
            
            # ============ NUMBERS IN DOMAIN ============
            features['digits_in_domain'] = sum(c.isdigit() for c in extracted.domain)
            features['digits_in_url'] = sum(c.isdigit() for c in url)
            
            # ============ SPECIAL CHARACTERS IN DOMAIN ============
            domain = extracted.domain + '.' + extracted.suffix
            features['special_chars_in_domain'] = sum(1 for c in domain if c in '-_')
            
            # ============ PHISHING KEYWORDS ============
            phishing_words = [
                'login', 'secure', 'account', 'verify', 'bank', 'webscr',
                'signin', 'authenticate', 'confirm', 'update', 'password',
                'credential', 'sso', '2fa', 'security', 'unlock', 'restore',
                'recover', 'validate', 'verification', 'auth', 'authorize'
            ]
            url_lower = url.lower()
            features['phishing_words_count'] = sum(1 for word in phishing_words if word in url_lower)
            
            # ============ URL SHORTENERS ============
            features['is_shortened'] = 1 if any(short in url_lower for short in self.url_shorteners) else 0
            
            # ============ MULTIPLE SUBDOMAINS ============
            features['multiple_subdomains'] = 1 if subdomain.count('.') >= 2 else 0
            
            # ============ EXCESSIVE HYPHENS ============
            features['excessive_hyphens'] = 1 if url.count('-') > 3 else 0
            
            # ============ HTTPS IN DOMAIN (deceptive) ============
            features['https_in_domain'] = 1 if 'https' in extracted.domain else 0
            
            # ============ NUMBER OF SLASHES ============
            features['slash_count'] = url.count('/')
            features['deep_link'] = 1 if url.count('/') > 5 else 0
            
            # ============ BRAND NAME IN SUBDOMAIN (suspicious) ============
            brands = ['paypal', 'amazon', 'apple', 'microsoft', 'google', 'netflix', 'facebook']
            features['brand_in_subdomain'] = 1 if any(brand in subdomain.lower() for brand in brands) else 0
            
            # ============ BRAND NAME IN PATH (suspicious) ============
            features['brand_in_path'] = 1 if any(brand in parsed.path.lower() for brand in brands) else 0
            
            # ============ URL HAS PORT NUMBER ============
            features['has_port'] = 1 if ':' in parsed.netloc and not parsed.netloc.endswith(':80') and not parsed.netloc.endswith(':443') else 0
            
            # ============ ENCODED CHARACTERS ============
            features['encoded_chars'] = url.count('%') + url.count('+')
            
            # ============ AGE OF DOMAIN (simulated - would need WHOIS API) ============
            # For now, we'll use a heuristic: .tk, .ml, .ga, .cf are often short-lived
            features['suspicious_country_tld'] = 1 if any(tld.endswith(x) for x in ['.tk', '.ml', '.ga', '.cf', '.gq']) else 0
            
        except Exception as e:
            # If parsing fails, set default values
            print(f"Warning: Error extracting URL features from {url}: {e}")
            default_features = [
                'url_length', 'domain_length', 'subdomain_length', 'path_length', 'query_length',
                'dot_count', 'hyphen_count', 'underscore_count', 'slash_count', 'question_count',
                'equal_count', 'at_count', 'and_count', 'percent_count', 'has_https', 'has_http',
                'has_ip', 'suspicious_tld', 'subdomain_count', 'has_subdomain', 'long_subdomain',
                'digits_in_domain', 'digits_in_url', 'special_chars_in_domain', 'phishing_words_count',
                'is_shortened', 'multiple_subdomains', 'excessive_hyphens', 'https_in_domain',
                'slash_count', 'deep_link', 'brand_in_subdomain', 'brand_in_path', 'has_port',
                'encoded_chars', 'suspicious_country_tld'
            ]
            for feat in default_features:
                features[feat] = 0
        
        return features
    
    def get_feature_names(self, feature_type='email'):
        """Get list of feature names"""
        if feature_type == 'email':
            return [
                'keyword_count', 'urgency_count', 'has_url', 'url_count',
                'email_length', 'word_count', 'special_char_count',
                'question_count', 'has_personal_greeting', 'exclamation_count',
                'contains_email', 'suspicious_phrases'
            ]
        else:  # URL
            return [
                'url_length', 'domain_length', 'subdomain_length', 'path_length', 'query_length',
                'dot_count', 'hyphen_count', 'underscore_count', 'slash_count', 'question_count',
                'equal_count', 'at_count', 'and_count', 'percent_count', 'has_https', 'has_http',
                'has_ip', 'suspicious_tld', 'subdomain_count', 'has_subdomain', 'long_subdomain',
                'digits_in_domain', 'digits_in_url', 'special_chars_in_domain', 'phishing_words_count',
                'is_shortened', 'multiple_subdomains', 'excessive_hyphens', 'https_in_domain',
                'slash_count', 'deep_link', 'brand_in_subdomain', 'brand_in_path', 'has_port',
                'encoded_chars', 'suspicious_country_tld'
            ]