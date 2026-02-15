# test_ml_loading.py - Test if ML models load properly
import os
import sys

print("="*50)
print("TESTING ML MODEL LOADING")
print("="*50)

# Check if models directory exists
models_dir = 'models'
if os.path.exists(models_dir):
    print(f"✓ Models directory found: {models_dir}")
    files = os.listdir(models_dir)
    print(f"  Files: {files}")
else:
    print(f"✗ Models directory not found!")
    sys.exit(1)

# Try to import ml_detector directly
try:
    from ml_detector import ml_detector
    print("✓ ml_detector imported successfully")
    
    # Try to load models
    print("\nAttempting to load models...")
    loaded = ml_detector.load_models()
    
    if loaded:
        print("✓✓ ML MODELS LOADED SUCCESSFULLY!")
        
        # Test a prediction
        test_url = "http://secure-verify-account-now.xyz"
        result = ml_detector.predict_url(test_url)
        if result:
            print(f"✓ Test prediction: {result['prediction']} with {result['confidence']:.2%} confidence")
        else:
            print("✗ Test prediction failed")
    else:
        print("✗ Models failed to load")
        
except Exception as e:
    print(f"✗ Error: {e}")
    import traceback
    traceback.print_exc()