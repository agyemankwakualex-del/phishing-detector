# diagnose_url.py
from app import app
from ml_detector import ml_detector
from detector import SimplePhishingDetector

print("="*60)
print("URL DETECTION DIAGNOSTIC")
print("="*60)

# Check ML models
print("\n1. ML MODEL STATUS:")
print("-" * 40)
ml_detector.load_models()
print(f"ML Detector ready: {ml_detector.url_model is not None}")

# Test direct ML prediction
print("\n2. DIRECT ML PREDICTION:")
print("-" * 40)
test_url = "http://secure-verify-account-now.xyz"
result = ml_detector.predict_url(test_url)
if result:
    print(f"URL: {test_url}")
    print(f"ML Prediction: {result['prediction']}")
    print(f"Confidence: {result['confidence']:.2%}")
    print(f"Model used: {result.get('model_used', 'Unknown')}")
else:
    print("❌ ML prediction failed!")

# Test rule-based prediction
print("\n3. RULE-BASED PREDICTION:")
print("-" * 40)
simple = SimplePhishingDetector()
result = simple.check_url(test_url)
print(f"URL: {test_url}")
print(f"Rule-based: {'Phishing' if result['is_phishing'] else 'Legitimate'}")
print(f"Risk level: {result.get('risk_level', 'N/A')}")

print("\n" + "="*60)
print("Check your browser - are you seeing ML or Rule-based results?")
print("Look for 'Machine Learning' or 'Rule-based' badge on results page")
print("="*60)