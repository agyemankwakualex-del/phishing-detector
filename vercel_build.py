# vercel_build.py - Run this during build
import os
import sys

print("🚀 Running Vercel build setup...")

# Train models if they don't exist
if not os.path.exists('models/email_model.pkl'):
    print("📊 Training ML models...")
    import train_model
    print("✅ Models trained successfully!")
else:
    print("✅ Models already exist")

print("🎉 Build setup complete!")