import pandas as pd
import numpy as np
import pickle
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from features import FeatureExtractor
import os

class MLPhishingDetector:
    def __init__(self):
        self.email_model = None
        self.url_model = None
        self.feature_extractor = FeatureExtractor()
        self.email_features = self.feature_extractor.get_feature_names('email')
        self.url_features = self.feature_extractor.get_feature_names('url')
    
    def load_and_prepare_data(self):
        """Load and prepare training data"""
        # Check if dataset exists
        if not os.path.exists('data/email_dataset.csv'):
            print("Creating synthetic dataset...")
            from prepare_data import prepare_training_data
            prepare_training_data()
        
        # Load dataset
        df = pd.read_csv('data/email_dataset.csv')
        
        # Extract features
        X = []
        y = df['label'].values
        
        for email in df['email']:
            features = self.feature_extractor.extract_email_features(email)
            # Convert to list in correct order
            feature_vector = [features.get(feat, 0) for feat in self.email_features]
            X.append(feature_vector)
        
        return np.array(X), np.array(y)
    
    def train_email_model(self):
        """Train the email classification model"""
        print("Training email model...")
        
        # Load data
        X, y = self.load_and_prepare_data()
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42
        )
        
        # Train model
        self.email_model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42
        )
        
        self.email_model.fit(X_train, y_train)
        
        # Evaluate
        y_pred = self.email_model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        
        print(f"Email Model Accuracy: {accuracy:.2%}")
        print("Classification Report:")
        print(classification_report(y_test, y_pred, 
                                   target_names=['Legitimate', 'Phishing']))
        
        # Save model
        with open('models/email_model.pkl', 'wb') as f:
            pickle.dump(self.email_model, f)
        
        # Save feature names
        with open('models/email_features.pkl', 'wb') as f:
            pickle.dump(self.email_features, f)
        
        print("Model saved successfully!")
    
    def train_url_model(self):
        """Train URL model using public dataset"""
        print("Training URL model...")
        
        # For now, we'll create synthetic URL data
        # In a real project, you'd use datasets like:
        # https://www.unb.ca/cic/datasets/url-2016.html
        
        synthetic_urls = [
            # Phishing URLs
            "http://secure-login-verify-account.com",
            "http://bank-account-update.info",
            "http://free-prize-claim.xyz",
            "http://192.168.1.100/login",
            "https://paypal-secure-update.com@phishing-site.ru",
            # Legitimate URLs
            "https://www.google.com",
            "https://github.com",
            "https://stackoverflow.com/questions",
            "https://www.amazon.com",
            "https://www.youtube.com"
        ]
        
        synthetic_labels = [1, 1, 1, 1, 1, 0, 0, 0, 0, 0]  # 1=phishing, 0=legitimate
        
        # Extract features
        X = []
        for url in synthetic_urls:
            features = self.feature_extractor.extract_url_features(url)
            feature_vector = [features.get(feat, 0) for feat in self.url_features]
            X.append(feature_vector)
        
        X = np.array(X)
        y = np.array(synthetic_labels)
        
        # Split and train
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.3, random_state=42
        )
        
        self.url_model = RandomForestClassifier(
            n_estimators=50,
            max_depth=8,
            random_state=42
        )
        
        self.url_model.fit(X_train, y_train)
        
        # Save model
        with open('models/url_model.pkl', 'wb') as f:
            pickle.dump(self.url_model, f)
        
        # Save feature names
        with open('models/url_features.pkl', 'wb') as f:
            pickle.dump(self.url_features, f)
        
        print("URL model saved!")
    
    def load_models(self):
        """Load trained models"""
        try:
            with open('models/email_model.pkl', 'rb') as f:
                self.email_model = pickle.load(f)
            with open('models/email_features.pkl', 'rb') as f:
                self.email_features = pickle.load(f)
            
            with open('models/url_model.pkl', 'rb') as f:
                self.url_model = pickle.load(f)
            with open('models/url_features.pkl', 'rb') as f:
                self.url_features = pickle.load(f)
            
            print("Models loaded successfully!")
            return True
        except FileNotFoundError:
            print("Models not found. Please train them first.")
            return False
    
    def predict_email(self, text):
        """Predict if email is phishing"""
        if self.email_model is None:
            if not self.load_models():
                return None
        
        # Extract features
        features = self.feature_extractor.extract_email_features(text)
        feature_vector = [features.get(feat, 0) for feat in self.email_features]
        
        # Make prediction
        prediction = self.email_model.predict([feature_vector])[0]
        probability = self.email_model.predict_proba([feature_vector])[0]
        
        return {
            'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
            'confidence': float(max(probability)),
            'probability_phishing': float(probability[1]),
            'probability_legitimate': float(probability[0]),
            'features': features
        }
    
    def predict_url(self, url):
        """Predict if URL is phishing"""
        if self.url_model is None:
            if not self.load_models():
                return None
        
        # Extract features
        features = self.feature_extractor.extract_url_features(url)
        feature_vector = [features.get(feat, 0) for feat in self.url_features]
        
        # Make prediction
        prediction = self.url_model.predict([feature_vector])[0]
        probability = self.url_model.predict_proba([feature_vector])[0]
        
        return {
            'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
            'confidence': float(max(probability)),
            'probability_phishing': float(probability[1]),
            'probability_legitimate': float(probability[0]),
            'features': features
        }

if __name__ == "__main__":
    # Create models directory
    os.makedirs('models', exist_ok=True)
    
    # Train models
    detector = MLPhishingDetector()
    detector.train_email_model()
    detector.train_url_model()