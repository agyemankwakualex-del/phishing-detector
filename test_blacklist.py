# test_blacklist.py
from blacklist_checker import BlacklistChecker

def test_blacklist_checker():
    checker = BlacklistChecker()
    
    test_urls = [
        "http://fake-bank-login.com",  # In local blacklist
        "https://www.google.com",       # Should be safe
        "http://secure-verify-account.xyz",  # In local blacklist
        "https://www.github.com",       # Should be safe
        "http://login-verify-example.com",  # Simulated phishtank hit
    ]
    
    print("Testing Blacklist Checker")
    print("=" * 60)
    
    for url in test_urls:
        print(f"\nChecking: {url}")
        result = checker.check_url_against_multiple_sources(url)
        
        if result['blacklisted']:
            print(f"  ⚠️  BLACKLISTED - Sources: {', '.join(result['sources'])}")
        else:
            print(f"  ✅ Clean - Not in blacklists")
        
        if result['cache']:
            print("  (Cached result)")

if __name__ == "__main__":
    test_blacklist_checker()