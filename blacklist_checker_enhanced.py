# blacklist_checker_enhanced.py - Complete Blacklist Checking with Google Safe Browsing & URLhaus
import requests
import json
import os
import hashlib
from datetime import datetime, timedelta
from urllib.parse import urlparse
import socket
import dns.resolver

class EnhancedBlacklistChecker:
    def __init__(self, cache_dir='cache'):
        self.cache_dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)
        self.cache_duration = timedelta(hours=6)  # Cache for 6 hours
        
        # Get API key from environment variable
        self.google_api_key = os.getenv('GOOGLE_SAFEBROWSING_API_KEY', '')
        
        # Statistics tracking
        self.stats = {
            'total_checks': 0,
            'cache_hits': 0,
            'api_calls': 0,
            'blacklisted_found': 0
        }
        
        print(f"✓ Enhanced Blacklist Checker initialized")
        if self.google_api_key:
            print(f"  - Google Safe Browsing: ACTIVE")
        else:
            print(f"  - Google Safe Browsing: Set GOOGLE_SAFEBROWSING_API_KEY in .env file")
        print(f"  - URLhaus: ACTIVE (no API key needed)")
    
    def check_google_safebrowsing(self, url):
        """Check URL using Google Safe Browsing API (primary source)"""
        if not self.google_api_key:
            return {'unsafe': False, 'source': 'google_safebrowsing', 'error': 'No API key'}
        
        try:
            api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.google_api_key}"
            
            payload = {
                'client': {
                    'clientId': 'phishing-detector',
                    'clientVersion': '1.0.0'
                },
                'threatInfo': {
                    'threatTypes': [
                        'MALWARE', 
                        'SOCIAL_ENGINEERING', 
                        'UNWANTED_SOFTWARE',
                        'POTENTIALLY_HARMFUL_APPLICATION',
                        'THREAT_TYPE_UNSPECIFIED'
                    ],
                    'platformTypes': ['ANY_PLATFORM'],
                    'threatEntryTypes': ['URL'],
                    'threatEntries': [{'url': url}]
                }
            }
            
            response = requests.post(api_url, json=payload, timeout=10)
            self.stats['api_calls'] += 1
            
            if response.status_code == 200:
                data = response.json()
                has_matches = 'matches' in data
                
                threat_types = []
                if has_matches:
                    for match in data.get('matches', []):
                        threat_types.append(match.get('threatType', 'Unknown'))
                
                return {
                    'unsafe': has_matches,
                    'matches': data.get('matches', []),
                    'threat_types': threat_types,
                    'source': 'Google Safe Browsing'
                }
            else:
                print(f"Google Safe Browsing API error: {response.status_code}")
                
        except Exception as e:
            print(f"Google Safe Browsing error: {e}")
        
        return {'unsafe': False, 'source': 'Google Safe Browsing'}
    
    def check_urlhaus(self, url):
        """Check URL against URLhaus (free, no API key needed)"""
        try:
            response = requests.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url},
                timeout=10,
                headers={'Content-Type': 'application/x-www-form-urlencoded'}
            )
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get('query_status') == 'ok':
                    return {
                        'blacklisted': True,
                        'threat': data.get('threat', ''),
                        'tags': data.get('tags', []),
                        'urlhaus_reference': data.get('urlhaus_reference', ''),
                        'source': 'URLhaus'
                    }
                elif data.get('query_status') == 'no_results':
                    return {'blacklisted': False, 'source': 'URLhaus'}
                    
        except Exception as e:
            print(f"URLhaus error: {e}")
        
        return {'blacklisted': False, 'source': 'URLhaus'}
    
    def check_ip_quality(self, url):
        """Check URL using IPQualityScore (optional free tier)"""
        # This is optional - get free API key from ipqualityscore.com
        api_key = os.getenv('IPQUALITY_API_KEY', '')
        
        if not api_key:
            return {'unsafe': False, 'source': 'ipquality'}
        
        try:
            api_url = f"https://ipqualityscore.com/api/json/url/{api_key}/{url}"
            response = requests.get(api_url, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'unsafe': data.get('unsafe', False),
                    'risk_score': data.get('risk_score', 0),
                    'source': 'IPQualityScore'
                }
        except:
            pass
        
        return {'unsafe': False, 'source': 'ipquality'}
    
    def check_dnsbl(self, url):
        """Check domain against DNS-based blacklists"""
        try:
            # Extract domain from URL
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path
            
            # Remove port if present
            if ':' in domain:
                domain = domain.split(':')[0]
            
            # DNSBL queries
            blacklists = [
                'zen.spamhaus.org',
                'b.barracudacentral.org',
                'bl.spamcop.net'
            ]
            
            results = []
            for bl in blacklists:
                try:
                    query = f"{domain}.{bl}"
                    answers = dns.resolver.resolve(query, 'A')
                    if answers:
                        results.append(bl)
                except:
                    pass
            
            return {
                'blacklisted': len(results) > 0,
                'blacklists': results,
                'source': 'DNSBL'
            }
        except Exception as e:
            return {'blacklisted': False, 'source': 'DNSBL', 'error': str(e)}
    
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
                
                cache_time = datetime.fromisoformat(data['timestamp'])
                if datetime.now() - cache_time < self.cache_duration:
                    self.stats['cache_hits'] += 1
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
    
    def check_url_against_multiple_sources(self, url):
        """
        Check URL against multiple blacklist sources
        This method name matches what app.py expects!
        """
        self.stats['total_checks'] += 1
        
        # Check cache first
        cached_result = self._load_from_cache(url)
        if cached_result:
            cached_result['cache'] = True
            return cached_result
        
        results = {
            'blacklisted': False,
            'sources': [],
            'details': {},
            'cache': False,
            'timestamp': datetime.now().isoformat()
        }
        
        print(f"\n  🔍 Checking URL against blacklists: {url}")
        
        # 1. Google Safe Browsing (primary)
        print(f"  - Querying Google Safe Browsing...")
        gsb_result = self.check_google_safebrowsing(url)
        results['details']['google_safebrowsing'] = gsb_result
        if gsb_result.get('unsafe', False):
            results['blacklisted'] = True
            results['sources'].append('Google Safe Browsing')
            threat_list = ', '.join(gsb_result.get('threat_types', ['Unknown']))
            print(f"    ⚠ FOUND! Threats: {threat_list}")
        else:
            print(f"    ✓ Clean")
        
        # 2. URLhaus (malware URLs)
        print(f"  - Querying URLhaus...")
        urlhaus_result = self.check_urlhaus(url)
        results['details']['urlhaus'] = urlhaus_result
        if urlhaus_result.get('blacklisted', False):
            results['blacklisted'] = True
            results['sources'].append('URLhaus')
            print(f"    ⚠ FOUND! Threat: {urlhaus_result.get('threat', 'Unknown')}")
        else:
            print(f"    ✓ Clean")
        
        # 3. Local blacklist check
        if self._check_local_blacklist(url):
            results['blacklisted'] = True
            results['sources'].append('Local Blacklist')
            print(f"    ⚠ Found in local blacklist")
        
        # Optional: DNSBL check (commented out by default - requires dnspython)
        # dnsbl_result = self.check_dnsbl(url)
        # results['details']['dnsbl'] = dnsbl_result
        # if dnsbl_result.get('blacklisted', False):
        #     results['blacklisted'] = True
        #     results['sources'].extend(dnsbl_result.get('blacklists', []))
        
        if results['blacklisted']:
            self.stats['blacklisted_found'] += 1
            print(f"  ✅ FINAL: URL is BLACKLISTED (sources: {', '.join(results['sources'])})")
        else:
            print(f"  ✅ FINAL: URL is clean - not found in any blacklist")
        
        # Save to cache
        self._save_to_cache(url, results)
        
        return results
    
    # Alias for backward compatibility
    comprehensive_check = check_url_against_multiple_sources
    
    def _check_local_blacklist(self, url):
        """Check against local blacklist file"""
        blacklist_file = 'local_blacklist.txt'
        
        if not os.path.exists(blacklist_file):
            return False
        
        try:
            with open(blacklist_file, 'r') as f:
                blacklisted_urls = [line.strip() for line in f 
                                  if line.strip() and not line.startswith('#')]
            
            url_lower = url.lower()
            for bad_url in blacklisted_urls:
                # Remove comments if any
                if '#' in bad_url:
                    bad_url = bad_url.split('#')[0].strip()
                if bad_url and bad_url in url_lower:
                    return True
        except:
            pass
        
        return False
    
    def add_to_local_blacklist(self, url, reason=""):
        """Add URL to local blacklist"""
        try:
            with open('local_blacklist.txt', 'a') as f:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                f.write(f"{url} # {reason} - {timestamp}\n")
            return True
        except:
            return False
    
    def get_stats(self):
        """Get blacklist checker statistics"""
        return self.stats
    
    def test_blacklist(self):
        """Run a quick test of all blacklist sources"""
        print("\n" + "="*60)
        print("TESTING BLACKLIST CHECKER")
        print("="*60)
        
        test_urls = [
            "http://secure-verify-account-now.xyz",  # Should be suspicious
            "https://www.google.com",                  # Should be clean
            "http://bit.ly/3kL9xR2",                   # URL shortener
            "http://amazon-payment-confirm.top",       # Suspicious TLD
        ]
        
        for url in test_urls:
            print(f"\n🔍 Testing: {url}")
            result = self.check_url_against_multiple_sources(url)
            print(f"   Blacklisted: {result['blacklisted']}")
            print(f"   Sources: {result['sources']}")
            print("-" * 40)
        
        print(f"\n📊 Statistics: {self.get_stats()}")

# Create global instance
blacklist_checker = EnhancedBlacklistChecker()

# Run test if file is executed directly
if __name__ == "__main__":
    # Test the blacklist checker
    checker = EnhancedBlacklistChecker()
    checker.test_blacklist()