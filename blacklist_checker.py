# blacklist_checker.py - FIXED method names
import requests
import time
import hashlib
from datetime import datetime, timedelta
import json
import os

class BlacklistChecker:
    def __init__(self, cache_dir='cache'):
        self.cache_dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)
        
        # Cache expiration time (1 hour)
        self.cache_duration = timedelta(hours=1)
    
    def _get_cache_path(self, url):
        """Generate cache file path for a URL"""
        url_hash = hashlib.md5(url.encode()).hexdigest()
        return os.path.join(self.cache_dir, f"{url_hash}.json")
    
    def _load_from_cache(self, url):
        """Load check result from cache"""
        cache_path = self._get_cache_path(url)
        
        if os.path.exists(cache_path):
            try:
                with open(cache_path, 'r') as f:
                    data = json.load(f)
                
                # Check if cache is still valid
                cache_time = datetime.fromisoformat(data['timestamp'])
                if datetime.now() - cache_time < self.cache_duration:
                    return data['result']
            except:
                pass
        
        return None
    
    def _save_to_cache(self, url, result):
        """Save check result to cache"""
        cache_path = self._get_cache_path(url)
        
        cache_data = {
            'timestamp': datetime.now().isoformat(),
            'result': result
        }
        
        try:
            with open(cache_path, 'w') as f:
                json.dump(cache_data, f)
        except:
            pass
    
    # ===== FIXED METHOD NAME - This matches what app.py calls =====
    def check_url_against_multiple_sources(self, url):
        """
        Check URL against multiple blacklist sources
        This method name matches what app.py expects!
        """
        # First check cache
        cached_result = self._load_from_cache(url)
        if cached_result:
            cached_result['cache'] = True
            return cached_result
        
        results = {
            'blacklisted': False,
            'sources': [],
            'details': {},
            'cache': False
        }
        
        # Check against local blacklist
        if self._check_local_blacklist(url):
            results['blacklisted'] = True
            results['sources'].append('local_blacklist')
        
        # Check against simulated blacklists
        pt_result = self._check_phishtank_simulated(url)
        if pt_result.get('in_database'):
            results['blacklisted'] = True
            results['sources'].append('phishtank')
            results['details']['phishtank'] = pt_result
        
        uh_result = self._check_urlhaus_simulated(url)
        if uh_result.get('blacklisted'):
            results['blacklisted'] = True
            results['sources'].append('urlhaus')
            results['details']['urlhaus'] = uh_result
        
        # Save to cache
        self._save_to_cache(url, results)
        
        return results
    
    # ===== ALIAS METHOD - Keep both names for compatibility =====
    def comprehensive_check(self, url):
        """Alias method for backward compatibility"""
        return self.check_url_against_multiple_sources(url)
    
    def _check_local_blacklist(self, url):
        """Check against your own maintained blacklist"""
        blacklist_file = 'local_blacklist.txt'
        
        if not os.path.exists(blacklist_file):
            return False
        
        try:
            with open(blacklist_file, 'r') as f:
                blacklisted_urls = [line.strip() for line in f if line.strip()]
            
            for bad_url in blacklisted_urls:
                if bad_url in url:
                    return True
        except:
            pass
        
        return False
    
    def _check_phishtank_simulated(self, url):
        """Simulated PhishTank check"""
        suspicious_patterns = [
            'login-verify', 'account-update', 'secure-bank',
            'password-reset-urgent', 'verify-account', 'security-alert',
            'paypal', 'amazon', 'apple', 'microsoft', 'netflix',
            'bank', 'credit-union', 'chase', 'wells-fargo'
        ]
        
        url_lower = url.lower()
        for pattern in suspicious_patterns:
            if pattern in url_lower:
                return {
                    'in_database': True,
                    'verified': True,
                    'verified_at': datetime.now().isoformat()
                }
        
        return {'in_database': False}
    
    def _check_urlhaus_simulated(self, url):
        """Simulated URLhaus check"""
        suspicious_tlds = ['.xyz', '.top', '.club', '.biz', '.info', '.online', '.tk', '.ml', '.ga', '.cf']
        
        url_lower = url.lower()
        for tld in suspicious_tlds:
            if url_lower.endswith(tld):
                return {
                    'blacklisted': True,
                    'threat': 'malware_download',
                    'tags': ['malware', 'phishing']
                }
        
        return {'blacklisted': False}
    
    def add_to_local_blacklist(self, url, reason=""):
        """Add a URL to your local blacklist"""
        try:
            with open('local_blacklist.txt', 'a') as f:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                f.write(f"{url} # {reason} - {timestamp}\n")
            return True
        except:
            return False

# Create a global instance for easy import
blacklist_checker = BlacklistChecker()