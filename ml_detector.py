# ml_detector.py - Complete Machine Learning Detector
import pickle
import numpy as np
import os
import sys
from features import FeatureExtractor

class MLPhishingDetector:
    def __init__(self):
        self.email_model = None
        self.url_model = None
        self.feature_extractor = FeatureExtractor()
        self.email_features = None
        self.url_features = None
    
    def load_models(self):
        """Load trained models from files"""
        try:
            models_loaded = False
            
            # Get the absolute path to the models directory
            base_dir = os.path.dirname(os.path.abspath(__file__))
            models_dir = os.path.join(base_dir, 'models')
            
            print(f"Looking for models in: {models_dir}")
            
            # Check if models directory exists
            if not os.path.exists(models_dir):
                print(f"✗ Models directory not found at {models_dir}")
                print("  Run 'python train_model.py' first!")
                return False
            
            # List files in models directory
            model_files = os.listdir(models_dir)
            print(f"  Found files: {model_files}")
            
            # Load email model
            email_model_path = os.path.join(models_dir, 'email_model.pkl')
            if os.path.exists(email_model_path):
                with open(email_model_path, 'rb') as f:
                    self.email_model = pickle.load(f)
                print("✓ Email ML model loaded successfully")
                models_loaded = True
            else:
                print(f"✗ Email model not found at {email_model_path}")
            
            # Load email features
            email_features_path = os.path.join(models_dir, 'email_features.pkl')
            if os.path.exists(email_features_path):
                with open(email_features_path, 'rb') as f:
                    self.email_features = pickle.load(f)
                print("✓ Email features loaded successfully")
            else:
                print("✗ Email features not found, using default features")
                self.email_features = self.feature_extractor.get_feature_names('email')
            
            # Load URL model
            url_model_path = os.path.join(models_dir, 'url_model.pkl')
            if os.path.exists(url_model_path):
                with open(url_model_path, 'rb') as f:
                    self.url_model = pickle.load(f)
                print("✓ URL ML model loaded successfully")
                models_loaded = True
            else:
                print(f"✗ URL model not found at {url_model_path}")
            
            # Load URL features
            url_features_path = os.path.join(models_dir, 'url_features.pkl')
            if os.path.exists(url_features_path):
                with open(url_features_path, 'rb') as f:
                    self.url_features = pickle.load(f)
                print("✓ URL features loaded successfully")
            else:
                print("✗ URL features not found, using default features")
                self.url_features = self.feature_extractor.get_feature_names('url')
            
            if models_loaded:
                print("✓ ML models are ready for predictions!")
            else:
                print("⚠ No ML models were loaded. Run train_model.py first.")
            
            return models_loaded
            
        except Exception as e:
            print(f"✗ Error loading models: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def predict_email(self, text):
        """Predict if email is phishing using ML"""
        if self.email_model is None:
            print("✗ Email model not loaded. Cannot make predictions.")
            return None
        
        try:
            # Extract features
            features = self.feature_extractor.extract_email_features(text)
            
            # Create feature vector in correct order
            if self.email_features:
                feature_vector = [features.get(feat, 0) for feat in self.email_features]
            else:
                feature_vector = list(features.values())
            
            # Convert to numpy array and reshape for single prediction
            feature_vector = np.array(feature_vector).reshape(1, -1)
            
            # Make prediction
            prediction = self.email_model.predict(feature_vector)[0]
            
            # Get probability scores
            if hasattr(self.email_model, 'predict_proba'):
                probability = self.email_model.predict_proba(feature_vector)[0]
                confidence = float(max(probability))
                prob_phishing = float(probability[1]) if len(probability) > 1 else 0.0
                prob_legitimate = float(probability[0]) if len(probability) > 0 else 0.0
            else:
                # Fallback if model doesn't support predict_proba
                confidence = 0.85 if prediction == 1 else 0.85
                prob_phishing = 0.85 if prediction == 1 else 0.15
                prob_legitimate = 0.15 if prediction == 1 else 0.85
            
            return {
                'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
                'confidence': confidence,
                'probability_phishing': prob_phishing,
                'probability_legitimate': prob_legitimate,
                'features': features,
                'model_used': 'Machine Learning (Random Forest)',
                'prediction_code': int(prediction)
            }
            
        except Exception as e:
            print(f"✗ Error predicting email: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def predict_url(self, url):
        """Predict if URL is phishing using ML"""
        if self.url_model is None:
            print("✗ URL model not loaded. Cannot make predictions.")
            return None
        
        try:
            # Extract features
            features = self.feature_extractor.extract_url_features(url)
            
            # Create feature vector in correct order
            if self.url_features:
                feature_vector = [features.get(feat, 0) for feat in self.url_features]
            else:
                feature_vector = list(features.values())
            
            # Convert to numpy array and reshape for single prediction
            feature_vector = np.array(feature_vector).reshape(1, -1)
            
            # Make prediction
            prediction = self.url_model.predict(feature_vector)[0]
            
            # Get probability scores
            if hasattr(self.url_model, 'predict_proba'):
                probability = self.url_model.predict_proba(feature_vector)[0]
                confidence = float(max(probability))
                prob_phishing = float(probability[1]) if len(probability) > 1 else 0.0
                prob_legitimate = float(probability[0]) if len(probability) > 0 else 0.0
            else:
                # Fallback if model doesn't support predict_proba
                confidence = 0.85 if prediction == 1 else 0.85
                prob_phishing = 0.85 if prediction == 1 else 0.15
                prob_legitimate = 0.15 if prediction == 1 else 0.85
            
            return {
                'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
                'confidence': confidence,
                'probability_phishing': prob_phishing,
                'probability_legitimate': prob_legitimate,
                'features': features,
                'model_used': 'Machine Learning (Random Forest)',
                'prediction_code': int(prediction)
            }
            
        except Exception as e:
            print(f"✗ Error predicting URL: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def get_model_info(self):
        """Get information about loaded models"""
        info = {
            'email_model_loaded': self.email_model is not None,
            'url_model_loaded': self.url_model is not None,
            'email_features_count': len(self.email_features) if self.email_features else 0,
            'url_features_count': len(self.url_features) if self.url_features else 0
        }
        
        if self.email_model:
            info['email_model_type'] = type(self.email_model).__name__
        
        if self.url_model:
            info['url_model_type'] = type(self.url_model).__name__
        
        return info

# Create a global instance for easy import
ml_detector = MLPhishingDetector()

# Test function to verify the detector works
def test_detector():
    """Test the ML detector with sample inputs"""
    print("="*60)
    print("TESTING ML PHISHING DETECTOR")
    print("="*60)
    
    detector = MLPhishingDetector()
    
    # Load models
    print("\n1. Loading models...")
    if not detector.load_models():
        print("❌ Failed to load models. Run train_model.py first!")
        return
    
    print("\n2. Testing email predictions...")
    test_emails = [
        "URGENT: Your account has been compromised! Click here to verify now!",
        "Hi John, meeting tomorrow at 10am. Thanks, Sarah"
    ]
    
    for i, email in enumerate(test_emails):
        print(f"\n   Test Email {i+1}:")
        print(f"   Content: {email[:50]}...")
        result = detector.predict_email(email)
        if result:
            print(f"   Prediction: {result['prediction']}")
            print(f"   Confidence: {result['confidence']:.2%}")
        else:
            print("   ❌ Prediction failed")
    
    print("\n3. Testing URL predictions...")
    test_urls = [
        "http://secure-verify-account-now.xyz",
        "https://www.google.com"
    ]
    
    for i, url in enumerate(test_urls):
        print(f"\n   Test URL {i+1}:")
        print(f"   URL: {url}")
        result = detector.predict_url(url)
        if result:
            print(f"   Prediction: {result['prediction']}")
            print(f"   Confidence: {result['confidence']:.2%}")
        else:
            print("   ❌ Prediction failed")
    
    print("\n" + "="*60)
    print("TEST COMPLETE")
    print("="*60)

# Run test if this file is executed directly
if __name__ == "__main__":
    test_detector()