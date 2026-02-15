# app.py - Main Flask Application - FIXED VERSION
from flask import Flask, render_template, request, jsonify, send_file
import os
from datetime import datetime
import os

# Production settings for Vercel
if os.environ.get('VERCEL'):
    # Use in-memory or temporary database for Vercel
    import tempfile
    TEMP_DB = os.path.join(tempfile.gettempdir(), 'scans.db')
    os.environ['DATABASE_PATH'] = TEMP_DB
    
    # Disable PDF reports on Vercel (file system limitations)
    os.environ['DISABLE_PDF'] = 'true'
    
# Load environment variables
try:
    from dotenv import load_dotenv
    load_dotenv()
    print("✓ Environment variables loaded")
except ImportError:
    print("⚠ python-dotenv not installed")

# Import core modules
try:
    from detector import SimplePhishingDetector
    from ml_detector import ml_detector
    from database import db
    print("✓ Core modules imported")
except Exception as e:
    print(f"✗ Core import error: {e}")
    # Minimal fallbacks
    class SimplePhishingDetector:
        def check_email(self, text): return {'is_phishing': False}
        def check_url(self, url): return {'is_phishing': False}
    ml_detector = type('MLDetector', (), {'load_models': lambda: False})()

# Try to import blacklist checker
try:
    from blacklist_checker_enhanced import blacklist_checker
    print("✓✅ Enhanced blacklist checker loaded")
    enhanced_blacklist = True
except:
    try:
        from blacklist_checker import blacklist_checker
        print("✓ Standard blacklist checker loaded")
        enhanced_blacklist = False
    except:
        class FallbackBlacklistChecker:
            def check_url_against_multiple_sources(self, url):
                return {'blacklisted': False, 'sources': []}
        blacklist_checker = FallbackBlacklistChecker()
        enhanced_blacklist = False
        print("✓ Fallback blacklist checker created")

# Import PDF reporter
try:
    from pdf_reporter import pdf_reporter
    print("✓ PDF reporter loaded successfully")
    pdf_available = True
except Exception as e:
    print(f"⚠ PDF reporter not available: {e}")
    pdf_available = False
    pdf_reporter = None

app = Flask(__name__)
simple_detector = SimplePhishingDetector()

# Initialize ML models
print("\n" + "="*50)
print("LOADING ML MODELS...")
print("="*50)
try:
    ml_loaded = ml_detector.load_models()
    if ml_loaded:
        print("✓✅ ML MODELS LOADED SUCCESSFULLY!")
        # Test URL model
        test_result = ml_detector.predict_url("http://test.com")
        if test_result:
            print(f"✓ URL MODEL WORKING")
    else:
        print("⚠ ML models not available")
except Exception as e:
    print(f"⚠ ML loading error: {e}")
    ml_loaded = False

# Rest of your app.py remains exactly the same...
# [Keep all the routes and functions as they were]

# Initialize database on startup
try:
    stats = db.get_statistics()
    print(f"✓ Database connected - Total scans: {stats.get('total_scans', 0)}")
except:
    print("⚠ Database not yet initialized")

@app.route('/')
def home():
    """Home page with input form"""
    try:
        stats = db.get_statistics()
    except:
        stats = {'total_scans': 0}
    return render_template('index.html', ml_available=ml_loaded, stats=stats, 
                          enhanced_blacklist=enhanced_blacklist, pdf_available=pdf_available)

@app.route('/history')
def history():
    """View scan history"""
    try:
        scans = db.get_recent_scans(50)
        stats = db.get_statistics()
    except Exception as e:
        print(f"Error loading history: {e}")
        scans = []
        stats = {'total_scans': 0, 'results': {}, 'by_type': {}, 'today_scans': 0}
    return render_template('history.html', scans=scans, stats=stats, 
                          pdf_available=pdf_available)

@app.route('/check', methods=['POST'])
def check():
    """Process phishing check request"""
    # Get form data
    email_content = request.form.get('email_content', '').strip()
    url = request.form.get('url', '').strip()
    use_ml = request.form.get('use_ml', 'false') == 'true'
    check_blacklist = request.form.get('check_blacklist', 'false') == 'true'
    
    # Validate input
    if not email_content and not url:
        return render_template('result_enhanced.html', 
                             error="Please enter either email content or URL")
    
    # Initialize result variables
    result = None
    details = {}
    detector_type = "Rule-based"
    blacklist_result = None
    
    try:
        # ============ PROCESS EMAIL ============
        if email_content:
            print(f"\n📧 Processing EMAIL (ML enabled: {use_ml}, ML available: {ml_loaded})")
            print(f"  Email preview: {email_content[:100]}...")
            
            if use_ml and ml_loaded:
                detector_type = "Machine Learning"
                result_data = ml_detector.predict_email(email_content)
                
                if result_data:
                    result = result_data['prediction']
                    details = result_data
                    print(f"  ✓ ML Prediction: {result} (Confidence: {result_data['confidence']:.2%})")
                else:
                    # Fallback to rule-based
                    print("  ⚠ ML prediction failed, falling back to rule-based")
                    result_data = simple_detector.check_email(email_content)
                    result = "Phishing" if result_data.get('is_phishing', False) else "Legitimate"
                    details = result_data
                    detector_type = "Rule-based (ML fallback)"
            else:
                result_data = simple_detector.check_email(email_content)
                result = "Phishing" if result_data.get('is_phishing', False) else "Legitimate"
                details = result_data
                details['detector_type'] = "Rule-based"
        
        # ============ PROCESS URL ============
        elif url:
            print(f"\n🔗 Processing URL (ML enabled: {use_ml}, ML available: {ml_loaded})")
            print(f"  URL: {url}")
            
            # Check blacklist if requested - WITH ERROR HANDLING
            if check_blacklist:
                try:
                    print("  🌐 Checking blacklists...")
                    blacklist_result = blacklist_checker.check_url_against_multiple_sources(url)
                    
                    if blacklist_result.get('blacklisted'):
                        sources = ', '.join(blacklist_result.get('sources', []))
                        print(f"    ⚠ BLACKLISTED! Found in: {sources}")
                    else:
                        print(f"    ✓ Clean - not found in any blacklist")
                        
                except Exception as e:
                    print(f"  ⚠ Blacklist check failed: {e}")
                    blacklist_result = {'blacklisted': False, 'sources': [], 'cache': False, 'error': str(e)}
            
            # ===== TRY ML FIRST =====
            if use_ml and ml_loaded:
                detector_type = "Machine Learning"
                print("  🤖 Attempting ML prediction...")
                result_data = ml_detector.predict_url(url)
                
                if result_data:
                    result = result_data['prediction']
                    details = result_data
                    print(f"  ✓ ML Prediction: {result} (Confidence: {result_data['confidence']:.2%})")
                    
                    # Override with blacklist result if found
                    if blacklist_result and blacklist_result.get('blacklisted', False):
                        result = "Phishing"
                        details['blacklist_override'] = True
                        details['blacklist_sources'] = blacklist_result.get('sources', [])
                        print(f"  ⚠ Blacklist override: Marked as Phishing")
                else:
                    # ML failed - fallback to rule-based
                    print("  ⚠ ML prediction failed, falling back to rule-based")
                    result_data = simple_detector.check_url(url)
                    result = "Phishing" if result_data.get('is_phishing', False) else "Legitimate"
                    details = result_data
                    detector_type = "Rule-based (ML fallback)"
            
            # ===== USE RULE-BASED =====
            else:
                print("  🔍 Using rule-based detection")
                result_data = simple_detector.check_url(url)
                result = "Phishing" if result_data.get('is_phishing', False) else "Legitimate"
                details = result_data
                details['detector_type'] = "Rule-based"
                
                # Override with blacklist result if found
                if blacklist_result and blacklist_result.get('blacklisted', False):
                    result = "Phishing"
                    details['blacklist_override'] = True
                    details['blacklist_sources'] = blacklist_result.get('sources', [])
                    print(f"  ⚠ Blacklist override: Marked as Phishing")
        
        # If no result was determined
        if result is None:
            result = "Unable to determine"
            details = {'message': 'Analysis failed', 'risk_level': 'Unknown'}
        
        print(f"\n✅ Final result: {result} (using {detector_type})")
        
        # ============ SAVE TO DATABASE ============
        try:
            scan_type = 'email' if email_content else 'url'
            input_preview = email_content[:200] if email_content else url
            confidence = details.get('confidence') if details else None
            
            db.save_scan(
                scan_type=scan_type,
                input_content=input_preview,
                result=result,
                confidence=confidence,
                detector_type=detector_type,
                details=details
            )
            print(f"  ✓ Scan saved to database")
        except Exception as e:
            print(f"  ⚠ Could not save to database: {e}")
        
    except Exception as e:
        print(f"✗ Error in check endpoint: {e}")
        import traceback
        traceback.print_exc()
        result = "Error"
        details = {'error': str(e), 'message': 'An error occurred during analysis'}
    
    return render_template('result_enhanced.html', 
                         result=result, 
                         details=details,
                         detector_type=detector_type,
                         blacklist_result=blacklist_result,
                         email_content=email_content[:200] if email_content else '',
                         url=url,
                         ml_available=ml_loaded,
                         pdf_available=pdf_available)

# ============ PDF REPORT ROUTES ============

@app.route('/download_report/<int:scan_id>')
def download_report(scan_id):
    """Download PDF report for a specific scan"""
    try:
        # Get scan from database
        import sqlite3
        import json
        
        conn = sqlite3.connect('scans.db')
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            return jsonify({'error': 'Scan not found'}), 404
        
        # Convert to dict
        scan = dict(row)
        if scan['details']:
            scan['details'] = json.loads(scan['details'])
        
        # Add timestamp if not present
        if 'timestamp' not in scan:
            scan['timestamp'] = datetime.now().isoformat()
        
        # Generate PDF
        pdf_path = pdf_reporter.generate_scan_report(scan)
        
        if pdf_path and os.path.exists(pdf_path):
            return send_file(pdf_path, as_attachment=True, 
                           download_name=f"phishing_report_{scan_id}.pdf")
        else:
            return jsonify({'error': 'PDF generation failed'}), 500
        
    except Exception as e:
        print(f"Error generating report: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/download_history_report')
def download_history_report():
    """Download PDF report of all scan history"""
    try:
        # Get all scans from database
        import sqlite3
        import json
        
        conn = sqlite3.connect('scans.db')
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM scans ORDER BY timestamp DESC LIMIT 100")
        rows = cursor.fetchall()
        conn.close()
        
        scans = []
        for row in rows:
            scan = dict(row)
            if scan['details']:
                scan['details'] = json.loads(scan['details'])
            scans.append(scan)
        
        if not scans:
            return jsonify({'error': 'No scans found'}), 404
        
        # Generate PDF
        pdf_path = pdf_reporter.generate_history_report(scans)
        
        if pdf_path and os.path.exists(pdf_path):
            return send_file(pdf_path, as_attachment=True, 
                           download_name="phishing_history_report.pdf")
        else:
            return jsonify({'error': 'PDF generation failed'}), 500
        
    except Exception as e:
        print(f"Error generating history report: {e}")
        return jsonify({'error': str(e)}), 500

# ============ THEME ROUTE ============

@app.route('/api/theme', methods=['POST'])
def save_theme_preference():
    """Save user theme preference"""
    try:
        data = request.json
        theme = data.get('theme', 'light')
        
        # You could save this to user session or database
        # For now, just return success
        
        return jsonify({
            'success': True, 
            'theme': theme,
            'message': f'Theme set to {theme}'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============ API ROUTES ============

@app.route('/api/predict', methods=['POST'])
def api_predict():
    """API endpoint for programmatic access"""
    try:
        data = request.json
        
        if not data:
            return jsonify({'error': 'No JSON data provided'}), 400
        
        if 'email' in data:
            if ml_loaded:
                result = ml_detector.predict_email(data['email'])
            else:
                result = simple_detector.check_email(data['email'])
        elif 'url' in data:
            if ml_loaded:
                result = ml_detector.predict_url(data['url'])
            else:
                result = simple_detector.check_url(data['url'])
        else:
            return jsonify({'error': 'No email or URL provided'}), 400
        
        # Save API scan to database
        try:
            db.save_scan(
                scan_type='email' if 'email' in data else 'url',
                input_content=data.get('email', data.get('url', ''))[:200],
                result=result.get('prediction', result.get('is_phishing', 'Unknown')),
                confidence=result.get('confidence'),
                detector_type='Machine Learning' if ml_loaded else 'Rule-based',
                details=result
            )
        except:
            pass
        
        return jsonify(result)
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/check_blacklist', methods=['POST'])
def api_check_blacklist():
    """API endpoint for blacklist checking"""
    try:
        data = request.json
        
        if not data or 'url' not in data:
            return jsonify({'error': 'No URL provided'}), 400
        
        result = blacklist_checker.check_url_against_multiple_sources(data['url'])
        return jsonify(result)
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/blacklist_stats')
def blacklist_stats():
    """Get blacklist checker statistics"""
    try:
        if hasattr(blacklist_checker, 'get_stats'):
            stats = blacklist_checker.get_stats()
            return jsonify(stats)
        else:
            return jsonify({'error': 'Stats not available'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/report_phishing', methods=['POST'])
def report_phishing():
    """Allow users to report phishing URLs"""
    try:
        data = request.json or request.form
        
        if not data or 'url' not in data:
            return jsonify({'error': 'No URL provided'}), 400
        
        url = data['url']
        reason = data.get('reason', 'User reported')
        
        # Add to local blacklist
        if hasattr(blacklist_checker, 'add_to_local_blacklist'):
            success = blacklist_checker.add_to_local_blacklist(url, reason)
        else:
            # Fallback
            try:
                with open('local_blacklist.txt', 'a') as f:
                    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    f.write(f"{url} # {reason} - {timestamp}\n")
                success = True
            except:
                success = False
        
        if success:
            return jsonify({
                'success': True,
                'message': 'URL reported successfully and added to local blacklist'
            })
        else:
            return jsonify({
                'success': False,
                'message': 'Failed to report URL'
            }), 500
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/health')
def health():
    """Health check endpoint"""
    try:
        stats = db.get_statistics()
        db_status = "connected"
    except:
        stats = {}
        db_status = "error"
    
    # Get blacklist stats
    blacklist_stats = {}
    if hasattr(blacklist_checker, 'get_stats'):
        try:
            blacklist_stats = blacklist_checker.get_stats()
        except:
            pass
    
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'ml_loaded': ml_loaded,
        'database': db_status,
        'total_scans': stats.get('total_scans', 0),
        'pdf_available': pdf_available,
        'enhanced_blacklist': enhanced_blacklist,
        'blacklist_stats': blacklist_stats,
        'detectors': ['rule-based', 'ml' if ml_loaded else 'ml-unavailable']
    })

@app.route('/clear_history', methods=['POST'])
def clear_history():
    """Clear scan history (admin function)"""
    try:
        # This is a safety function - in production you'd want authentication
        import sqlite3
        conn = sqlite3.connect('scans.db')
        cursor = conn.cursor()
        cursor.execute("DELETE FROM scans")
        conn.commit()
        conn.close()
        return jsonify({'success': True, 'message': 'History cleared'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
# ============ API ROUTE FOR SCAN DETAILS ============

@app.route('/api/scan/<int:scan_id>')
def get_scan_details(scan_id):
    """Get detailed information about a specific scan"""
    try:
        import sqlite3
        import json
        
        conn = sqlite3.connect('scans.db')
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            return jsonify({'error': 'Scan not found'}), 404
        
        # Convert to dict
        scan = dict(row)
        
        # Parse details JSON if exists
        if scan['details']:
            try:
                scan['details'] = json.loads(scan['details'])
            except:
                scan['details'] = {'raw': scan['details']}
        
        return jsonify(scan)
        
    except Exception as e:
        print(f"Error fetching scan details: {e}")
        return jsonify({'error': str(e)}), 500
if __name__ == '__main__':
    # Create necessary directories
    for directory in ['cache', 'models', 'data', 'reports']:
        os.makedirs(directory, exist_ok=True)
    
    # Initialize database on first run
    try:
        from database import Database
        init_db = Database()
        print("✓ Database initialized")
    except:
        pass
    
    print("\n" + "="*70)
    print("🚀 PHISHING DETECTOR WEB APPLICATION - ULTIMATE EDITION")
    print("="*70)
    print(f"🤖 ML Models Loaded: {'✅ YES' if ml_loaded else '❌ NO'}")
    if ml_loaded:
        print(f"   - Email Model: {'✅' if ml_detector.email_model else '❌'}")
        print(f"   - URL Model: {'✅' if ml_detector.url_model else '❌'}")
    print(f"💾 Database: ✅ Connected")
    print(f"📊 Blacklist Checker: {'✅ Enhanced (Google+URLhaus)' if enhanced_blacklist else '⚠ Standard/Fallback'}")
    print(f"📄 PDF Reports: {'✅ Available' if pdf_available else '⚠ Not available'}")
    print(f"🌙 Dark Mode: ✅ Available")
    print(f"🌐 Running on: http://localhost:5000")
    print(f"📊 History page: http://localhost:5000/history")
    print("="*70)
    print("\n⚠️  Make sure to check 'Machine Learning Analysis' on the website!")
    print("="*70 + "\n")
    
    app.run(debug=True, host='0.0.0.0', port=5000)