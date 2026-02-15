# database.py - Complete Database Module with Vercel Support
import sqlite3
import json
import os
import tempfile
from datetime import datetime, timedelta
import threading
import time

class Database:
    def __init__(self, db_path=None):
        """
        Initialize database connection
        Automatically handles Vercel deployment by using temp directory
        """
        # Determine database path based on environment
        if db_path is None:
            # Check if running on Vercel
            if os.environ.get('VERCEL'):
                # Use temporary directory on Vercel (writable location)
                temp_dir = tempfile.gettempdir()
                self.db_path = os.path.join(temp_dir, 'phishing_scans.db')
                print(f"✓ Vercel detected - Using temp database: {self.db_path}")
            else:
                # Use local database file
                self.db_path = os.environ.get('DATABASE_PATH', 'scans.db')
                print(f"✓ Local database: {self.db_path}")
        else:
            self.db_path = db_path
        
        # Initialize database
        self.init_database()
        
        # Start cleanup thread for old scans (optional)
        self.start_cleanup_thread()
    
    def init_database(self):
        """Create database tables if they don't exist"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Create scans table with all necessary fields
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_type TEXT NOT NULL,
                    input_content TEXT NOT NULL,
                    result TEXT NOT NULL,
                    confidence REAL,
                    detector_type TEXT,
                    details TEXT,
                    ip_address TEXT,
                    user_agent TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create index for faster queries
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_scans_timestamp 
                ON scans(timestamp DESC)
            ''')
            
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_scans_result 
                ON scans(result)
            ''')
            
            # Create users table (for future authentication)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    email TEXT UNIQUE,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_login DATETIME
                )
            ''')
            
            # Create blacklist cache table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS blacklist_cache (
                    url_hash TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    result TEXT NOT NULL,
                    checked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    expires_at DATETIME
                )
            ''')
            
            conn.commit()
            conn.close()
            print(f"✓ Database initialized successfully at {self.db_path}")
            
        except Exception as e:
            print(f"✗ Error initializing database: {e}")
            # On Vercel, we might have permission issues - try alternative path
            if os.environ.get('VERCEL'):
                self.handle_vercel_permission_error(e)
    
    def get_connection(self):
        """Get database connection with proper settings"""
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
            conn.row_factory = sqlite3.Row  # Return rows as dictionaries
            return conn
        except sqlite3.OperationalError as e:
            print(f"✗ Database connection error: {e}")
            # Try to reconnect with different path on Vercel
            if os.environ.get('VERCEL'):
                return self.handle_vercel_reconnect()
            raise e
    
    def handle_vercel_permission_error(self, original_error):
        """Handle permission errors on Vercel by trying alternative paths"""
        try:
            # Try /tmp directory (always writable on Vercel)
            temp_dir = '/tmp' if os.name != 'nt' else tempfile.gettempdir()
            alt_path = os.path.join(temp_dir, 'phishing_scans.db')
            print(f"⚠ Trying alternative database path: {alt_path}")
            
            self.db_path = alt_path
            conn = sqlite3.connect(alt_path)
            conn.close()
            
            # Retry initialization
            self.init_database()
            
        except Exception as e:
            print(f"✗ Critical database error on Vercel: {e}")
            # Last resort - use in-memory database (data lost on restart)
            self.db_path = ':memory:'
            print("⚠ Falling back to in-memory database")
            self.init_database()
    
    def handle_vercel_reconnect(self):
        """Handle reconnection on Vercel"""
        try:
            # Try to reconnect to /tmp directory
            temp_dir = '/tmp' if os.name != 'nt' else tempfile.gettempdir()
            alt_path = os.path.join(temp_dir, 'phishing_scans.db')
            return sqlite3.connect(alt_path, timeout=10)
        except:
            # Ultimate fallback - in-memory database
            return sqlite3.connect(':memory:', timeout=10)
    
    def save_scan(self, scan_type, input_content, result, confidence=None, 
                  detector_type=None, details=None, ip_address=None, user_agent=None):
        """Save a scan result to database"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Convert details dict to JSON string
            details_json = json.dumps(details) if details else None
            
            # Truncate input content if too long
            if len(input_content) > 1000:
                input_content = input_content[:1000] + "..."
            
            cursor.execute('''
                INSERT INTO scans 
                (scan_type, input_content, result, confidence, detector_type, details, ip_address, user_agent)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (scan_type, input_content, result, confidence, detector_type, 
                  details_json, ip_address, user_agent))
            
            scan_id = cursor.lastrowid
            conn.commit()
            conn.close()
            
            print(f"  ✓ Scan #{scan_id} saved to database")
            return scan_id
            
        except Exception as e:
            print(f"  ⚠ Error saving scan: {e}")
            return None
    
    def get_recent_scans(self, limit=50, offset=0, result_filter=None, type_filter=None):
        """Get recent scans with optional filters"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            query = "SELECT * FROM scans WHERE 1=1"
            params = []
            
            if result_filter and result_filter != 'all':
                query += " AND result = ?"
                params.append(result_filter.capitalize())
            
            if type_filter and type_filter != 'all':
                query += " AND scan_type = ?"
                params.append(type_filter)
            
            query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            conn.close()
            
            # Convert to list of dicts
            scans = []
            for row in rows:
                scan = dict(row)
                if scan['details']:
                    try:
                        scan['details'] = json.loads(scan['details'])
                    except:
                        scan['details'] = {'raw': scan['details']}
                scans.append(scan)
            
            return scans
            
        except Exception as e:
            print(f"Error getting scans: {e}")
            return []
    
    def get_scan_by_id(self, scan_id):
        """Get a specific scan by ID"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
            row = cursor.fetchone()
            conn.close()
            
            if row:
                scan = dict(row)
                if scan['details']:
                    try:
                        scan['details'] = json.loads(scan['details'])
                    except:
                        scan['details'] = {'raw': scan['details']}
                return scan
            return None
            
        except Exception as e:
            print(f"Error getting scan #{scan_id}: {e}")
            return None
    
    def get_statistics(self):
        """Get comprehensive scan statistics"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            stats = {}
            
            # Total scans
            cursor.execute("SELECT COUNT(*) FROM scans")
            stats['total_scans'] = cursor.fetchone()[0]
            
            # Results breakdown
            cursor.execute("SELECT result, COUNT(*) FROM scans GROUP BY result")
            results = cursor.fetchall()
            stats['results'] = {row[0]: row[1] for row in results}
            
            # Scans by type
            cursor.execute("SELECT scan_type, COUNT(*) FROM scans GROUP BY scan_type")
            type_counts = cursor.fetchall()
            stats['by_type'] = {row[0]: row[1] for row in type_counts}
            
            # Today's scans
            cursor.execute("""
                SELECT COUNT(*) FROM scans 
                WHERE DATE(timestamp) = DATE('now', 'localtime')
            """)
            stats['today_scans'] = cursor.fetchone()[0]
            
            # This week's scans
            cursor.execute("""
                SELECT COUNT(*) FROM scans 
                WHERE timestamp >= datetime('now', '-7 days')
            """)
            stats['week_scans'] = cursor.fetchone()[0]
            
            # This month's scans
            cursor.execute("""
                SELECT COUNT(*) FROM scans 
                WHERE timestamp >= datetime('now', '-30 days')
            """)
            stats['month_scans'] = cursor.fetchone()[0]
            
            # Average confidence
            cursor.execute("SELECT AVG(confidence) FROM scans WHERE confidence IS NOT NULL")
            avg_conf = cursor.fetchone()[0]
            stats['avg_confidence'] = round(avg_conf, 3) if avg_conf else 0
            
            # Detector usage
            cursor.execute("SELECT detector_type, COUNT(*) FROM scans GROUP BY detector_type")
            detector_counts = cursor.fetchall()
            stats['detectors'] = {row[0]: row[1] for row in detector_counts}
            
            # Most active day
            cursor.execute("""
                SELECT DATE(timestamp) as day, COUNT(*) as count 
                FROM scans 
                GROUP BY day 
                ORDER BY count DESC 
                LIMIT 1
            """)
            top_day = cursor.fetchone()
            stats['busiest_day'] = top_day[0] if top_day else None
            
            conn.close()
            
            return stats
            
        except Exception as e:
            print(f"Error getting statistics: {e}")
            return {
                'total_scans': 0,
                'results': {},
                'by_type': {},
                'today_scans': 0,
                'week_scans': 0,
                'month_scans': 0,
                'avg_confidence': 0,
                'detectors': {}
            }
    
    def cache_blacklist_result(self, url, result, ttl_hours=6):
        """Cache blacklist check results"""
        try:
            import hashlib
            url_hash = hashlib.md5(url.encode()).hexdigest()
            expires_at = (datetime.now() + timedelta(hours=ttl_hours)).isoformat()
            
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT OR REPLACE INTO blacklist_cache (url_hash, url, result, expires_at)
                VALUES (?, ?, ?, ?)
            ''', (url_hash, url, json.dumps(result), expires_at))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            print(f"Error caching blacklist result: {e}")
    
    def get_cached_blacklist(self, url):
        """Get cached blacklist result if valid"""
        try:
            import hashlib
            url_hash = hashlib.md5(url.encode()).hexdigest()
            
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT result, expires_at FROM blacklist_cache 
                WHERE url_hash = ? AND expires_at > datetime('now')
            ''', (url_hash,))
            
            row = cursor.fetchone()
            conn.close()
            
            if row:
                return {
                    'result': json.loads(row[0]),
                    'expires_at': row[1],
                    'cache_hit': True
                }
            return None
            
        except Exception as e:
            print(f"Error getting cached blacklist: {e}")
            return None
    
    def delete_old_scans(self, days=30):
        """Delete scans older than specified days"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute("""
                DELETE FROM scans 
                WHERE timestamp < datetime('now', '-' || ? || ' days')
            """, (days,))
            
            deleted = cursor.rowcount
            conn.commit()
            conn.close()
            
            if deleted > 0:
                print(f"✓ Deleted {deleted} old scans (>{days} days)")
            
        except Exception as e:
            print(f"Error deleting old scans: {e}")
    
    def start_cleanup_thread(self, interval_hours=24):
        """Start background thread to clean up old scans"""
        def cleanup_job():
            while True:
                time.sleep(interval_hours * 3600)  # Convert hours to seconds
                try:
                    self.delete_old_scans(days=30)
                except:
                    pass
        
        # Start as daemon thread so it doesn't block app exit
        thread = threading.Thread(target=cleanup_job, daemon=True)
        thread.start()
        print(f"✓ Cleanup thread started (runs every {interval_hours} hours)")
    
    def export_scans_to_json(self, limit=1000):
        """Export scans to JSON format"""
        try:
            scans = self.get_recent_scans(limit=limit)
            return json.dumps(scans, indent=2, default=str)
        except Exception as e:
            print(f"Error exporting scans: {e}")
            return "[]"
    
    def clear_all_scans(self):
        """Clear all scans from database (admin function)"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute("DELETE FROM scans")
            count = cursor.rowcount
            conn.commit()
            conn.close()
            print(f"✓ Cleared {count} scans")
            return count
        except Exception as e:
            print(f"Error clearing scans: {e}")
            return 0
    
    def get_database_info(self):
        """Get database information"""
        return {
            'path': self.db_path,
            'exists': os.path.exists(self.db_path) if self.db_path != ':memory:' else False,
            'size': os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0,
            'vercel': os.environ.get('VERCEL', False),
            'temp_dir': tempfile.gettempdir() if os.environ.get('VERCEL') else None
        }

# Create global instance
try:
    db = Database()
except Exception as e:
    print(f"⚠ Error creating database instance: {e}")
    # Ultimate fallback - in-memory database
    db = Database(':memory:')

# Test function
def test_database():
    """Test database functionality"""
    print("\n" + "="*60)
    print("TESTING DATABASE MODULE")
    print("="*60)
    
    print(f"\n📁 Database path: {db.db_path}")
    print(f"🌐 Vercel mode: {os.environ.get('VERCEL', False)}")
    
    # Test save
    print("\n1. Testing save scan...")
    scan_id = db.save_scan(
        scan_type='url',
        input_content='http://test-phishing.com',
        result='Phishing',
        confidence=0.95,
        detector_type='Machine Learning',
        details={'features': {'test': 1}}
    )
    print(f"   ✓ Saved with ID: {scan_id}")
    
    # Test retrieve
    print("\n2. Testing retrieve scan...")
    scan = db.get_scan_by_id(scan_id)
    if scan:
        print(f"   ✓ Retrieved: {scan['result']} with {scan['confidence']*100:.1f}% confidence")
    
    # Test statistics
    print("\n3. Testing statistics...")
    stats = db.get_statistics()
    print(f"   ✓ Total scans: {stats['total_scans']}")
    print(f"   ✓ Today: {stats['today_scans']}")
    
    print("\n" + "="*60)
    print("DATABASE TEST COMPLETE")
    print("="*60)

if __name__ == "__main__":
    test_database()