# test_ml.py
from ml_detector import ml_detector

print("Testing ML detector...")
ml_loaded = ml_detector.load_models()
print(f"ML Loaded: {ml_loaded}")

if ml_loaded:
    # Test email prediction
    result = ml_detector.predict_email("URGENT: Verify your account now!")
    print(f"Email prediction: {result['prediction']}")
    print(f"Confidence: {result['confidence']:.2%}")
    
    # Test URL prediction
    result = ml_detector.predict_url("http://fake-bank-login.com")
    print(f"URL prediction: {result['prediction']}")
    print(f"Confidence: {result['confidence']:.2%}")
else:
    print("ML models not loaded. Run train_model.py first!")