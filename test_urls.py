# test_urls.py
from ml_detector import ml_detector
from detector import SimplePhishingDetector

print("="*60)
print("TESTING URL PHISHING DETECTION")
print("="*60)

# Load ML models
ml_detector.load_models()

# Test URLs
test_urls = [
    # Should be PHISHING
    "http://secure-verify-account-now.xyz",
    "http://paypal.secure-login-verify.com",
    "http://192.168.1.100/login",
    "http://amazon-payment-confirm.top",
    "http://bit.ly/3kL9xR2",
    
    # Should be LEGITIMATE
    "https://www.google.com",
    "https://github.com",
    "https://www.amazon.com",
    "https://www.paypal.com",
    "https://www.microsoft.com"
]

print("\n🔍 TESTING WITH MACHINE LEARNING:")
print("-" * 60)
for url in test_urls:
    result = ml_detector.predict_url(url)
    if result:
        print(f"URL: {url[:50]}...")
        print(f"  ➤ ML Prediction: {result['prediction']}")
        print(f"  ➤ Confidence: {result['confidence']:.2%}")
        print()

print("\n🔍 TESTING WITH RULE-BASED DETECTOR:")
print("-" * 60)
simple_detector = SimplePhishingDetector()
for url in test_urls:
    result = simple_detector.check_url(url)
    print(f"URL: {url[:50]}...")
    print(f"  ➤ Rule-based: {'Phishing' if result['is_phishing'] else 'Legitimate'}")
    print(f"  ➤ Risk: {result.get('risk_level', 'N/A')}")
    print()