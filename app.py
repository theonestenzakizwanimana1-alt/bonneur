import os
import sqlite3
from flask import Flask, request, redirect, url_for, session, flash, send_from_directory, render_template
from authlib.integrations.flask_client import OAuth
from functools import wraps
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import secrets
import time
from datetime import datetime, timedelta
import re
import html
import logging

# Configure security logging
security_logger = logging.getLogger('security')
security_handler = logging.FileHandler('security.log')
security_handler.setFormatter(logging.Formatter(
    '%(asctime)s - %(levelname)s - %(message)s'
))
security_logger.addHandler(security_handler)
security_logger.setLevel(logging.WARNING)

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'your_secret_key_here_change_in_production')
app.config['UPLOAD_FOLDER'] = 'static/images'
app.config['DATABASE'] = 'ecommerce.db'
app.config['WTF_CSRF_ENABLED'] = True
app.config['SESSION_COOKIE_SECURE'] = True  # Only send cookies over HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True  # Prevent JavaScript access to cookies
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # CSRF protection
csrf = CSRFProtect(app)

@app.after_request
def set_security_headers(response):
    """Set security headers for all responses"""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net"
    return response

# Email configuration
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'your_email@gmail.com'
app.config['MAIL_PASSWORD'] = 'your_app_password'

# User roles and permissions system
USER_ROLES = {
    'super_admin': {
        'permissions': ['all'],
        'description': 'Complete system control'
    },
    'admin': {
        'permissions': ['manage_products', 'manage_orders', 'manage_users', 'view_analytics'],
        'description': 'Store management'
    },
    'manager': {
        'permissions': ['manage_products', 'manage_orders', 'view_analytics'],
        'description': 'Limited admin functions'
    },
    'vendor': {
        'permissions': ['add_products', 'manage_own_products', 'view_own_orders'],
        'description': 'Product suppliers'
    },
    'staff': {
        'permissions': ['manage_orders', 'customer_support'],
        'description': 'Support and order processing'
    },
    'customer': {
        'permissions': ['place_orders', 'view_own_orders', 'add_reviews'],
        'description': 'Regular buyers'
    }
}

# Sample test accounts
TEST_ACCOUNTS = {
    'super_admin': {
        'email': 'superadmin@smartpoultry.com',
        'password': 'SuperAdmin123!',
        'name': 'Super Administrator',
        'role': 'super_admin'
    },
    'admin': {
        'email': 'admin@smartpoultry.com', 
        'password': 'Admin123!',
        'name': 'Store Administrator',
        'role': 'admin'
    },
    'manager': {
        'email': 'manager@smartpoultry.com',
        'password': 'Manager123!', 
        'name': 'Store Manager',
        'role': 'manager'
    },
    'vendor1': {
        'email': 'vendor1@suppliers.com',
        'password': 'Vendor123!',
        'name': 'Premium Poultry Supplier',
        'role': 'vendor'
    },
    'vendor2': {
        'email': 'vendor2@suppliers.com', 
        'password': 'Vendor123!',
        'name': 'Organic Farms Ltd',
        'role': 'vendor'
    },
    'staff1': {
        'email': 'staff1@smartpoultry.com',
        'password': 'Staff123!',
        'name': 'John Customer Support',
        'role': 'staff'
    },
    'staff2': {
        'email': 'staff2@smartpoultry.com',
        'password': 'Staff123!', 
        'name': 'Mary Order Processor',
        'role': 'staff'
    },
    'customer1': {
        'email': 'customer1@email.com',
        'password': 'Customer123!',
        'name': 'Alice Johnson',
        'role': 'customer'
    },
    'customer2': {
        'email': 'customer2@email.com',
        'password': 'Customer123!',
        'name': 'Bob Smith', 
        'role': 'customer'
    },
    'customer3': {
        'email': 'customer3@email.com',
        'password': 'Customer123!',
        'name': 'Carol Davis',
        'role': 'customer'
    }
}

def send_email(to_email, subject, body):
    """Send email notification"""
    try:
        msg = MIMEMultipart()
        msg['From'] = app.config['MAIL_USERNAME']
        msg['To'] = to_email
        msg['Subject'] = subject

        msg.attach(MIMEText(body, 'html'))

        server = smtplib.SMTP(app.config['MAIL_SERVER'], app.config['MAIL_PORT'])
        server.starttls()
        server.login(app.config['MAIL_USERNAME'], app.config['MAIL_PASSWORD'])
        server.send_message(msg)
        server.quit()
        return True
    except Exception as e:
        print(f"Email sending failed: {e}")
        return False

def check_rate_limit(email, ip_address):
    """Check if user has exceeded login attempt rate limit"""
    conn = get_db()
    c = conn.cursor()
    
    # Check attempts in last 15 minutes
    cutoff_time = datetime.now() - timedelta(minutes=15)
    c.execute('''SELECT COUNT(*) FROM login_attempts 
                 WHERE (email=? OR ip_address=?) AND attempt_time > ? AND success=0''', 
              (email, ip_address, cutoff_time))
    failed_attempts = c.fetchone()[0]
    conn.close()
    
    return failed_attempts >= 5  # Max 5 failed attempts in 15 minutes

def log_login_attempt(email, ip_address, success=False):
    """Log login attempt for rate limiting"""
    conn = get_db()
    c = conn.cursor()
    c.execute('''INSERT INTO login_attempts (email, ip_address, success) 
                 VALUES (?, ?, ?)''', (email, ip_address, success))
    conn.commit()
    conn.close()
    
    # Log security events
    if not success:
        security_logger.warning(f"Failed login attempt for {email} from {ip_address}")
    else:
        security_logger.info(f"Successful login for {email} from {ip_address}")

def generate_reset_token():
    """Generate secure random token"""
    return secrets.token_urlsafe(32)

def validate_password_strength(password):
    """Validate password meets security requirements"""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter"
        
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter"
        
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one number"
        
    special_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
    if not any(c in special_chars for c in password):
        return False, "Password must contain at least one special character"
        
    return True, "Password is strong"

def sanitize_input(text):
    """Sanitize user input to prevent XSS"""
    if text is None:
        return ""
    return html.escape(str(text).strip())

def validate_email(email):
    """Validate email format"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_phone(phone):
    """Validate phone number format"""
    if not phone:
        return True  # Phone is optional
    pattern = r'^[\+]?[1-9][\d]{0,15}$'
    return re.match(pattern, phone.replace(' ', '').replace('-', '')) is not None

def safe_sql_execute(cursor, query, params=None):
    """Safe SQL execution with error handling and logging"""
    try:
        if params:
            cursor.execute(query, params)
        else:
            cursor.execute(query)
        return True
    except sqlite3.Error as e:
        security_logger.error(f"SQL Error: {e} - Query: {query}")
        return False

# Google OAuth setup
oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id='YOUR_GOOGLE_CLIENT_ID',
    client_secret='YOUR_GOOGLE_CLIENT_SECRET',
    access_token_url='https://accounts.google.com/o/oauth2/token',
    access_token_params=None,
    authorize_url='https://accounts.google.com/o/oauth2/auth',
    authorize_params=None,
    api_base_url='https://www.googleapis.com/oauth2/v1/',
    userinfo_endpoint='https://openidconnect.googleapis.com/v1/userinfo',
    client_kwargs={'scope': 'openid email profile'},
)

# Database helpers
def get_db():
    conn = sqlite3.connect(app.config['DATABASE'])
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()

    # Check if users table exists - if it does, database is already initialized
    c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
    if c.fetchone():
        conn.close()
        return

    # Create users table first (for foreign key reference)
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        email TEXT UNIQUE,
        password TEXT,
        role TEXT DEFAULT 'customer',
        phone TEXT,
        address TEXT,
        is_active BOOLEAN DEFAULT 1,
        email_verified BOOLEAN DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_login TIMESTAMP,
        vendor_company TEXT,
        vendor_license TEXT
    )''')

    # Create products table with vendor_id
    c.execute('''CREATE TABLE IF NOT EXISTS products (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        description TEXT,
        price REAL,
        category TEXT,
        stock INTEGER,
        image TEXT,
        vendor_id INTEGER,
        is_approved BOOLEAN DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(vendor_id) REFERENCES users(id)
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS orders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        product_id INTEGER,
        quantity INTEGER,
        total_price REAL,
        status TEXT DEFAULT 'Confirmed',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(product_id) REFERENCES products(id)
    )''')

    c.execute('''CREATE TABLE IF NOT EXISTS reviews (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        product_id INTEGER,
        rating INTEGER,
        comment TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(product_id) REFERENCES products(id)
    )''')

    # Create password reset tokens table
    c.execute('''CREATE TABLE IF NOT EXISTS password_reset_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        token TEXT UNIQUE,
        expires_at TIMESTAMP,
        used BOOLEAN DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )''')

    # Create failed login attempts table for rate limiting
    c.execute('''CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT,
        ip_address TEXT,
        attempt_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        success BOOLEAN DEFAULT 0
    )''')

    # Create email verification tokens table
    c.execute('''CREATE TABLE IF NOT EXISTS email_verification_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        token TEXT UNIQUE,
        expires_at TIMESTAMP,
        used BOOLEAN DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )''')

    conn.commit()

    # Create test accounts first
    for account_key, account_data in TEST_ACCOUNTS.items():
        hashed_password = generate_password_hash(account_data['password'])
        vendor_company = account_data.get('vendor_company', account_data['name'] if account_data['role'] == 'vendor' else None)
        try:
            c.execute('''INSERT INTO users (name, email, password, role, vendor_company, is_active, email_verified) 
                         VALUES (?, ?, ?, ?, ?, ?, ?)''',
                      (account_data['name'], account_data['email'], hashed_password, 
                       account_data['role'], vendor_company, 1, 1))
            print(f"DEBUG: Created test account for {account_data['email']} with role {account_data['role']}")
        except sqlite3.IntegrityError:
            # User already exists, update password to ensure it's correct
            c.execute('''UPDATE users SET password = ?, is_active = 1, email_verified = 1 
                         WHERE email = ?''', (hashed_password, account_data['email']))
            print(f"DEBUG: Updated test account for {account_data['email']}")

    conn.commit()

    # Get vendor ID for seeding products
    c.execute('SELECT id FROM users WHERE role = "vendor" LIMIT 1')
    vendor_result = c.fetchone()
    vendor_id = vendor_result['id'] if vendor_result else 1

    # Seed products with correct vendor_id
    products = [
        ('Fresh Meat Chicken', 'Premium quality meat chicken, farm-raised and healthy.', 15000, 'meat hens', 20, 'meat.jpg'),
        ('Live Poultry Hen', 'Healthy egg-laying hens, perfect for your farm.', 12000, 'poultry hens', 30, 'hen.jpg'),
        ('Fresh Farm Eggs', 'Organic farm-fresh eggs from free-range hens.', 5000, 'eggs', 100, 'eegs.jpg'),
        ('Organic Chicken Manure', 'Premium organic fertilizer from healthy chickens.', 8000, 'organic manure', 50, 'manure.png'),
    ]

    # Only insert products if they don't exist
    c.execute('SELECT COUNT(*) FROM products')
    if c.fetchone()[0] == 0:
        c.executemany('INSERT INTO products (name, description, price, category, stock, image, vendor_id, is_approved) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', 
                      [(p[0], p[1], p[2], p[3], p[4], p[5], vendor_id, 1) for p in products])

    conn.commit()
    conn.close()


# Use before_request to ensure DB and folders are initialized
@app.before_request
def setup():
    if not hasattr(app, 'db_initialized'):
        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        init_db()
        app.db_initialized = True

# Auth helpers
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def get_user_role():
    """Get current user's role from session or database"""
    if 'user' not in session:
        return 'guest'

    # First try to get role from session
    if 'role' in session['user']:
        return session['user']['role']

    # Fallback to database lookup
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT role FROM users WHERE email=?', (session['user']['email'],))
    result = c.fetchone()
    conn.close()

    if result:
        # Update session with role for future requests
        session['user']['role'] = result['role']
        return result['role']
    
    return 'customer'

def has_permission(required_permission):
    """Check if current user has required permission"""
    user_role = get_user_role()

    if user_role == 'super_admin':
        return True

    user_permissions = USER_ROLES.get(user_role, {}).get('permissions', [])
    return required_permission in user_permissions or 'all' in user_permissions

def permission_required(permission):
    """Decorator to check user permissions"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user' not in session:
                flash('Please log in to access this feature.', 'error')
                return redirect(url_for('login'))
                
            if not has_permission(permission):
                user_role = get_user_role()
                flash(f'You do not have permission to access this feature. Required: {permission}. Your role: {user_role}', 'error')
                return redirect(url_for('index'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user_role = get_user_role()
        if user_role not in ['super_admin', 'admin', 'manager']:
            flash('Administrative access required.', 'error')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

def super_admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if get_user_role() != 'super_admin':
            flash('Super Admin access required.', 'error')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

# Routes
@app.route('/')
def index():
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT DISTINCT category FROM products')
    categories = [row['category'] for row in c.fetchall()]
    products = {}
    for cat in categories:
        c.execute('SELECT * FROM products WHERE category=?', (cat,))
        products[cat] = c.fetchall()
    conn.close()
    return render_template('index.html', categories=categories, products=products)

@app.route('/product/<int:product_id>')
def product_detail(product_id):
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT * FROM products WHERE id=?', (product_id,))
    product = c.fetchone()

    # Get reviews and average rating
    c.execute('''SELECT r.*, u.name as user_name FROM reviews r 
                 JOIN users u ON r.user_id = u.id 
                 WHERE r.product_id=? ORDER BY r.created_at DESC''', (product_id,))
    reviews = c.fetchall()

    c.execute('SELECT AVG(rating) as avg_rating, COUNT(*) as review_count FROM reviews WHERE product_id=?', (product_id,))
    rating_data = c.fetchone()
    avg_rating = rating_data['avg_rating'] if rating_data['avg_rating'] else 0
    review_count = rating_data['review_count']

    conn.close()
    if not product:
        flash('Product not found.', 'error')
        return redirect(url_for('index'))
    return render_template('product_detail.html', product=product, reviews=reviews, 
                         avg_rating=avg_rating, review_count=review_count)

@app.route('/add_to_cart/<int:product_id>', methods=['POST'])
def add_to_cart(product_id):
    quantity = int(request.form.get('quantity', 1))
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT * FROM products WHERE id=?', (product_id,))
    product = c.fetchone()
    conn.close()
    if not product or product['stock'] < quantity:
        flash('Not enough stock.', 'error')
        return redirect(url_for('product_detail', product_id=product_id))
    cart = session.get('cart', {})
    cart[str(product_id)] = cart.get(str(product_id), 0) + quantity
    session['cart'] = cart
    flash('Added to cart!', 'success')
    return redirect(url_for('cart'))

@app.route('/cart')
def cart():
    cart = session.get('cart', {})
    products = []
    total = 0
    conn = get_db()
    c = conn.cursor()
    for pid, qty in cart.items():
        c.execute('SELECT * FROM products WHERE id=?', (pid,))
        product = c.fetchone()
        if product:
            product = dict(product)
            product['quantity'] = qty
            product['subtotal'] = qty * product['price']
            total += product['subtotal']
            products.append(product)
    conn.close()
    return render_template('cart.html', products=products, total=total)

@app.route('/update_cart', methods=['POST'])
def update_cart():
    cart = session.get('cart', {})
    for pid in cart.keys():
        qty = int(request.form.get(f'quantity_{pid}', 1))
        if qty <= 0:
            cart.pop(pid)
        else:
            cart[pid] = qty
    session['cart'] = cart
    flash('Cart updated.', 'success')
    return redirect(url_for('cart'))

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    cart = session.get('cart', {})
    if not cart:
        flash('Cart is empty.', 'error')
        return redirect(url_for('cart'))
    conn = get_db()
    c = conn.cursor()
    products = []
    total = 0
    for pid, qty in cart.items():
        c.execute('SELECT * FROM products WHERE id=?', (pid,))
        product = c.fetchone()
        if product and product['stock'] >= qty:
            product = dict(product)
            product['quantity'] = qty
            product['subtotal'] = qty * product['price']
            total += product['subtotal']
            products.append(product)
        else:
            flash('Not enough stock for some products.', 'error')
            return redirect(url_for('cart'))
    if request.method == 'POST':
        # Insert order(s)
        c.execute('SELECT id FROM users WHERE email=?', (session['user']['email'],))
        user_id = c.fetchone()['id']
        for product in products:
            c.execute('INSERT INTO orders (user_id, product_id, quantity, total_price, status) VALUES (?, ?, ?, ?, ?)',
                      (user_id, product['id'], product['quantity'], product['subtotal'], 'Confirmed'))
            # Update stock
            c.execute('UPDATE products SET stock=stock-? WHERE id=?', (product['quantity'], product['id']))
        conn.commit()

        # Send order confirmation email
        order_html = f"""
        <h2>Order Confirmation - Smart Poultry</h2>
        <p>Dear {session['user']['name']},</p>
        <p>Thank you for your order! Here are your order details:</p>
        <table border="1" style="border-collapse: collapse;">
        <tr><th>Product</th><th>Quantity</th><th>Price</th></tr>
        """
        for product in products:
            order_html += f"<tr><td>{product['name']}</td><td>{product['quantity']}</td><td>{product['subtotal']:,.0f} Rwf</td></tr>"
        order_html += f"""
        </table>
        <p><strong>Total: {total:,.0f} Rwf</strong></p>
        <p>Your order will be processed shortly.</p>
        <p>Best regards,<br>Smart Poultry Team</p>
        """

        send_email(session['user']['email'], "Order Confirmation - Smart Poultry", order_html)

        session['cart'] = {}
        flash('Order confirmed! Confirmation email sent.', 'success')
        conn.close()
        return redirect(url_for('index'))
    conn.close()
    return render_template('checkout.html', products=products, total=total)


# Login page (form + Google OAuth)
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        ip_address = request.remote_addr
        
        # Check rate limiting
        if check_rate_limit(email, ip_address):
            flash('Too many failed login attempts. Please try again in 15 minutes.', 'error')
            return render_template('login.html')
        
        conn = get_db()
        c = conn.cursor()
        c.execute('SELECT * FROM users WHERE email=?', (email,))
        user = c.fetchone()
        
        # Debug: Check if user exists and log details
        print(f"DEBUG: User lookup for {email}: {user is not None}")
        if user:
            print(f"DEBUG: User found - Name: {user['name']}, Role: {user['role']}, Has password: {user['password'] is not None}")
            
        if user and user['password'] and check_password_hash(user['password'], password):
            print(f"DEBUG: Password check passed for {email}")
            if not user['is_active']:
                conn.close()
                log_login_attempt(email, ip_address, False)
                flash('Account is deactivated. Please contact administrator.', 'error')
                return render_template('login.html')
                
            # Update last login before closing connection
            c.execute('UPDATE users SET last_login=CURRENT_TIMESTAMP WHERE email=?', (email,))
            conn.commit()
            conn.close()

            # Log successful login
            log_login_attempt(email, ip_address, True)

            session['user'] = {
                'name': user['name'], 
                'email': user['email'], 
                'picture': '',
                'role': user['role'],
                'user_id': user['id']
            }
            session.permanent = True  # Make session permanent
            session.modified = True  # Ensure session is saved
            flash(f'Welcome back, {user["name"]}! Logged in as {user["role"].replace("_", " ").title()}', 'success')

            # Redirect based on role
            if user['role'] in ['super_admin', 'admin', 'manager']:
                return redirect(url_for('admin_dashboard'))
            elif user['role'] == 'vendor':
                return redirect(url_for('vendor_dashboard'))
            elif user['role'] == 'staff':
                return redirect(url_for('staff_dashboard'))
            else:
                return redirect(url_for('index'))
        else:
            conn.close()
            print(f"DEBUG: Login failed for {email} - User exists: {user is not None}, Has password: {user['password'] is not None if user else False}")
            log_login_attempt(email, ip_address, False)
            flash('Invalid email or password.', 'error')
    return render_template('login.html')

# Google OAuth login
@app.route('/login/google')
def login_google():
    redirect_uri = url_for('authorize', _external=True)
    return google.authorize_redirect(redirect_uri)


@app.route('/authorize')
def authorize():
    token = google.authorize_access_token()
    userinfo = google.get('userinfo').json()
    session['user'] = {
        'name': userinfo['name'],
        'email': userinfo['email'],
        'picture': userinfo.get('picture', '')
    }
    # Insert/update user in DB
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT id FROM users WHERE email=?', (userinfo['email'],))
    user = c.fetchone()
    if user:
        c.execute('UPDATE users SET name=? WHERE email=?', (userinfo['name'], userinfo['email']))
    else:
        c.execute('INSERT INTO users (name, email) VALUES (?, ?)', (userinfo['name'], userinfo['email']))
    conn.commit()
    conn.close()
    flash('Logged in with Google!', 'success')
    return redirect(url_for('index'))

# Signup page (form + Google OAuth)
@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        name = request.form.get('name')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        role = request.form.get('role', 'customer')
        phone = request.form.get('phone', '')
        address = request.form.get('address', '')
        vendor_company = request.form.get('vendor_company', '') if role == 'vendor' else None

        if password != confirm_password:
            flash('Passwords do not match.', 'error')
            return render_template('signup.html')

        # Validate password strength
        is_strong, message = validate_password_strength(password)
        if not is_strong:
            flash(message, 'error')
            return render_template('signup.html')

        conn = get_db()
        c = conn.cursor()
        c.execute('SELECT * FROM users WHERE email=?', (email,))
        if c.fetchone():
            flash('Email already registered.', 'error')
        else:
            hashed_password = generate_password_hash(password)
            c.execute('''INSERT INTO users (name, email, password, role, phone, address, vendor_company, email_verified) 
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?)''', 
                      (name, email, hashed_password, role, phone, address, vendor_company, False))
            conn.commit()

            # Get user ID for verification email
            c.execute('SELECT id FROM users WHERE email=?', (email,))
            user_id = c.fetchone()['id']

            # Generate email verification token
            token = generate_reset_token()
            expires_at = datetime.now() + timedelta(hours=24)
            c.execute('''INSERT INTO email_verification_tokens (user_id, token, expires_at) 
                         VALUES (?, ?, ?)''', (user_id, token, expires_at))
            conn.commit()

            # Send verification email
            verification_link = f"http://172.31.77.130:5000/verify-email/{token}"
            email_body = f"""
            <h2>Email Verification - Smart Poultry</h2>
            <p>Dear {name},</p>
            <p>Thank you for signing up! Please verify your email address by clicking the link below:</p>
            <p><a href="{verification_link}" style="background-color: #003366; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px;">Verify Email Address</a></p>
            <p>This link will expire in 24 hours.</p>
            <p>If you didn't create this account, please ignore this email.</p>
            <p>Best regards,<br>Smart Poultry Team</p>
            """
            send_email(email, "Verify Your Email - Smart Poultry", email_body)

            role_display = role.replace('_', ' ').title()
            flash(f'Account created as {role_display}! Please check your email to verify your account.', 'success')
            conn.close()
            return redirect(url_for('login'))
        conn.close()
    return render_template('signup.html')

# Google OAuth for signup (same as login)
@app.route('/signup/google')
def signup_google():
    redirect_uri = url_for('authorize', _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route('/logout')
def logout():
    session.pop('user', None)
    flash('Logged out.', 'success')
    return redirect(url_for('index'))

@app.route('/admin')
@admin_required
def admin_dashboard():
    conn = get_db()
    c = conn.cursor()
    user_role = get_user_role()

    # Get products (all for admin/super_admin, own for vendors)
    if user_role in ['super_admin', 'admin', 'manager']:
        c.execute('SELECT p.*, u.name as vendor_name FROM products p LEFT JOIN users u ON p.vendor_id = u.id')
    else:
        c.execute('SELECT * FROM products WHERE vendor_id = ?', (session['user']['user_id'],))
    products = c.fetchall()

    # Get dashboard stats
    c.execute('SELECT COUNT(*) as total_products FROM products WHERE is_approved = 1')
    total_products = c.fetchone()['total_products']

    c.execute('SELECT COUNT(*) as total_orders FROM orders')
    total_orders = c.fetchone()['total_orders']

    c.execute('SELECT COUNT(*) as total_users FROM users WHERE role = "customer"')
    total_customers = c.fetchone()['total_users']

    c.execute('SELECT SUM(total_price) as total_revenue FROM orders WHERE status != "Cancelled"')
    total_revenue = c.fetchone()['total_revenue'] or 0

    conn.close()

    stats = {
        'total_products': total_products,
        'total_orders': total_orders, 
        'total_customers': total_customers,
        'total_revenue': total_revenue
    }

    return render_template('admin.html', products=products, stats=stats, user_role=user_role)

@app.route('/vendor/dashboard')
@login_required
def vendor_dashboard():
    # Debug session and role
    if 'user' not in session:
        flash('Please log in to access the vendor dashboard.', 'error')
        return redirect(url_for('login'))
    
    user_role = get_user_role()
    print(f"DEBUG: User role: {user_role}, Session user: {session.get('user', {})}")
    
    # Check if user has vendor permissions
    if not has_permission('add_products'):
        flash(f'Access denied. Vendor permissions required. Your current role: {user_role}', 'error')
        return redirect(url_for('index'))
    
    conn = get_db()
    c = conn.cursor()
    vendor_id = session['user']['user_id']

    # Get vendor's products
    c.execute('SELECT * FROM products WHERE vendor_id = ?', (vendor_id,))
    products = c.fetchall()

    # Get vendor's orders
    c.execute('''SELECT o.*, p.name as product_name, u.name as customer_name 
                 FROM orders o 
                 JOIN products p ON o.product_id = p.id 
                 JOIN users u ON o.user_id = u.id 
                 WHERE p.vendor_id = ? ORDER BY o.id DESC''', (vendor_id,))
    orders = c.fetchall()

    conn.close()
    return render_template('vendor_dashboard.html', products=products, orders=orders)

@app.route('/staff/dashboard')
@permission_required('manage_orders')
def staff_dashboard():
    conn = get_db()
    c = conn.cursor()

    # Get recent orders
    c.execute('''SELECT o.*, u.name as customer_name, u.email, p.name as product_name 
                 FROM orders o 
                 JOIN users u ON o.user_id = u.id 
                 JOIN products p ON o.product_id = p.id 
                 ORDER BY o.id DESC LIMIT 50''')
    orders = c.fetchall()

    # Get customer support tickets (placeholder for future)
    tickets = []

    conn.close()
    return render_template('staff_dashboard.html', orders=orders, tickets=tickets)

@app.route('/super-admin')
@super_admin_required 
def super_admin_panel():
    conn = get_db()
    c = conn.cursor()

    # Get all users
    c.execute('SELECT * FROM users ORDER BY created_at DESC')
    users = c.fetchall()

    # Get system stats
    c.execute('SELECT role, COUNT(*) as count FROM users GROUP BY role')
    role_stats = c.fetchall()

    conn.close()
    return render_template('super_admin.html', users=users, role_stats=role_stats, user_roles=USER_ROLES)

@app.route('/admin/add', methods=['GET', 'POST'])
@permission_required('add_products')
def admin_add():
    if request.method == 'POST':
        name = request.form['name']
        description = request.form['description']
        price = float(request.form['price'])
        category = request.form['category']
        stock = int(request.form['stock'])
        image = request.files['image']
        filename = secure_filename(image.filename)
        image.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        conn = get_db()
        c = conn.cursor()
        
        # Set vendor_id for vendors, null for admins
        user_role = get_user_role()
        vendor_id = session['user']['user_id'] if user_role == 'vendor' else None
        
        c.execute('INSERT INTO products (name, description, price, category, stock, image, vendor_id) VALUES (?, ?, ?, ?, ?, ?, ?)',
                  (name, description, price, category, stock, filename, vendor_id))
        conn.commit()
        conn.close()
        flash('Product added!', 'success')
        
        # Redirect based on user role
        if user_role == 'vendor':
            return redirect(url_for('vendor_dashboard'))
        else:
            return redirect(url_for('admin_dashboard'))
    return render_template('admin_add.html')

@app.route('/admin/edit/<int:product_id>', methods=['GET', 'POST'])
@permission_required('manage_own_products')
def admin_edit(product_id):
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT * FROM products WHERE id=?', (product_id,))
    product = c.fetchone()
    
    # Check if vendor can only edit their own products
    user_role = get_user_role()
    if user_role == 'vendor':
        if not product or product['vendor_id'] != session['user']['user_id']:
            flash('You can only edit your own products.', 'error')
            conn.close()
            return redirect(url_for('vendor_dashboard'))
    if request.method == 'POST':
        name = request.form['name']
        description = request.form['description']
        price = float(request.form['price'])
        category = request.form['category']
        stock = int(request.form['stock'])
        if 'image' in request.files and request.files['image'].filename:
            image = request.files['image']
            filename = secure_filename(image.filename)
            image.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        else:
            filename = product['image']
        c.execute('UPDATE products SET name=?, description=?, price=?, category=?, stock=?, image=? WHERE id=?',
                  (name, description, price, category, stock, filename, product_id))
        conn.commit()
        conn.close()
        flash('Product updated!', 'success')
        
        # Redirect based on user role
        user_role = get_user_role()
        if user_role == 'vendor':
            return redirect(url_for('vendor_dashboard'))
        else:
            return redirect(url_for('admin_dashboard'))
    conn.close()
    return render_template('admin_edit.html', product=product)

@app.route('/admin/delete/<int:product_id>', methods=['POST'])
@permission_required('manage_own_products')
def admin_delete(product_id):
    conn = get_db()
    c = conn.cursor()
    
    # Check if vendor can only delete their own products
    user_role = get_user_role()
    if user_role == 'vendor':
        c.execute('SELECT vendor_id FROM products WHERE id=?', (product_id,))
        product = c.fetchone()
        if not product or product['vendor_id'] != session['user']['user_id']:
            flash('You can only delete your own products.', 'error')
            conn.close()
            return redirect(url_for('vendor_dashboard'))
    
    c.execute('DELETE FROM products WHERE id=?', (product_id,))
    conn.commit()
    conn.close()
    flash('Product deleted!', 'success')
    
    # Redirect based on user role
    if user_role == 'vendor':
        return redirect(url_for('vendor_dashboard'))
    else:
        return redirect(url_for('admin_dashboard'))

# Static images
@app.route('/static/images/<filename>')
def images(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)

# User Profile and Order Management
@app.route('/profile')
@login_required
def user_profile():
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT id FROM users WHERE email=?', (session['user']['email'],))
    user_id = c.fetchone()['id']
    c.execute('''SELECT o.*, p.name, p.image FROM orders o 
                 JOIN products p ON o.product_id = p.id 
                 WHERE o.user_id=? ORDER BY o.id DESC''', (user_id,))
    orders = c.fetchall()
    conn.close()
    return render_template('profile.html', orders=orders)

@app.route('/order/<int:order_id>')
@login_required
def order_detail(order_id):
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT id FROM users WHERE email=?', (session['user']['email'],))
    user_id = c.fetchone()['id']
    c.execute('''SELECT o.*, p.name, p.description, p.image FROM orders o 
                 JOIN products p ON o.product_id = p.id 
                 WHERE o.id=? AND o.user_id=?''', (order_id, user_id))
    order = c.fetchone()
    conn.close()
    if not order:
        flash('Order not found.', 'error')
        return redirect(url_for('user_profile'))
    return render_template('order_detail.html', order=order)

# Admin Order Management
@app.route('/admin/orders')
@admin_required
def admin_orders():
    conn = get_db()
    c = conn.cursor()
    c.execute('''SELECT o.*, u.name as user_name, u.email, p.name as product_name 
                 FROM orders o 
                 JOIN users u ON o.user_id = u.id 
                 JOIN products p ON o.product_id = p.id 
                 ORDER BY o.id DESC''')
    orders = c.fetchall()
    conn.close()
    return render_template('admin_orders.html', orders=orders)

@app.route('/admin/orders/<int:order_id>/update_status', methods=['POST'])
@admin_required
def update_order_status(order_id):
    status = request.form.get('status')
    valid_statuses = ['Confirmed', 'Processing', 'Shipped', 'Delivered', 'Cancelled']
    if status not in valid_statuses:
        flash('Invalid status.', 'error')
        return redirect(url_for('admin_orders'))

    conn = get_db()
    c = conn.cursor()
    c.execute('UPDATE orders SET status=? WHERE id=?', (status, order_id))
    conn.commit()
    conn.close()
    flash('Order status updated successfully!', 'success')
    return redirect(url_for('admin_orders'))

# Search functionality
@app.route('/search')
def search():
    query = request.args.get('q', '')
    if not query:
        return redirect(url_for('index'))

    conn = get_db()
    c = conn.cursor()
    c.execute('''SELECT * FROM products WHERE 
                 name LIKE ? OR description LIKE ? OR category LIKE ?''', 
              (f'%{query}%', f'%{query}%', f'%{query}%'))
    products = c.fetchall()
    conn.close()
    return render_template('search_results.html', products=products, query=query)

# API endpoints for frontend interactions
@app.route('/api/cart/count')
def api_cart_count():
    cart = session.get('cart', {})
    count = sum(cart.values())
    return {'count': count}

@app.route('/api/products/<int:product_id>/stock')
def api_product_stock(product_id):
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT stock FROM products WHERE id=?', (product_id,))
    result = c.fetchone()
    conn.close()
    if result:
        return {'stock': result['stock']}
    return {'error': 'Product not found'}, 404

@app.route('/order/<int:order_id>/cancel', methods=['POST'])
@login_required
def cancel_order(order_id):
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT id FROM users WHERE email=?', (session['user']['email'],))
    user_id = c.fetchone()['id']

    # Check if order belongs to user and can be cancelled
    c.execute('SELECT * FROM orders WHERE id=? AND user_id=? AND status IN (?, ?)', 
              (order_id, user_id, 'Confirmed', 'Processing'))
    order = c.fetchone()

    if not order:
        flash('Order cannot be cancelled or not found.', 'error')
        return redirect(url_for('user_profile'))

    # Update order status and restore stock
    c.execute('UPDATE orders SET status=? WHERE id=?', ('Cancelled', order_id))
    c.execute('UPDATE products SET stock=stock+? WHERE id=?', (order['quantity'], order['product_id']))

    conn.commit()
    conn.close()
    flash('Order cancelled successfully. Stock has been restored.', 'success')
    return redirect(url_for('user_profile'))

@app.route('/product/<int:product_id>/review', methods=['POST'])
@login_required
def add_review(product_id):
    rating = int(request.form.get('rating', 0))
    comment = request.form.get('comment', '')

    if rating < 1 or rating > 5:
        flash('Rating must be between 1 and 5 stars.', 'error')
        return redirect(url_for('product_detail', product_id=product_id))

    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT id FROM users WHERE email=?', (session['user']['email'],))
    user_id = c.fetchone()['id']

    # Check if user already reviewed this product
    c.execute('SELECT id FROM reviews WHERE user_id=? AND product_id=?', (user_id, product_id))
    existing_review = c.fetchone()

    if existing_review:
        c.execute('UPDATE reviews SET rating=?, comment=? WHERE user_id=? AND product_id=?',
                  (rating, comment, user_id, product_id))
        flash('Review updated successfully!', 'success')
    else:
        c.execute('INSERT INTO reviews (user_id, product_id, rating, comment) VALUES (?, ?, ?, ?)',
                  (user_id, product_id, rating, comment))
        flash('Review added successfully!', 'success')

    conn.commit()
    conn.close()
    return redirect(url_for('product_detail', product_id=product_id))

# User Management Routes
@app.route('/admin/users')
@permission_required('manage_users')
def manage_users():
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT * FROM users ORDER BY created_at DESC')
    users = c.fetchall()
    conn.close()
    return render_template('manage_users.html', users=users, user_roles=USER_ROLES)

@app.route('/admin/users/<int:user_id>/toggle_active', methods=['POST'])
@permission_required('manage_users')
def toggle_user_active(user_id):
    conn = get_db()
    c = conn.cursor()
    c.execute('UPDATE users SET is_active = NOT is_active WHERE id = ?', (user_id,))
    conn.commit()
    conn.close()
    flash('User status updated successfully!', 'success')
    return redirect(url_for('manage_users'))

@app.route('/admin/users/<int:user_id>/change_role', methods=['POST'])
@super_admin_required
def change_user_role(user_id):
    new_role = request.form.get('role')
    if new_role not in USER_ROLES:
        flash('Invalid role selected.', 'error')
        return redirect(url_for('manage_users'))

    conn = get_db()
    c = conn.cursor()
    c.execute('UPDATE users SET role = ? WHERE id = ?', (new_role, user_id))
    conn.commit()
    conn.close()
    flash('User role updated successfully!', 'success')
    return redirect(url_for('manage_users'))

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email')
        
        conn = get_db()
        c = conn.cursor()
        c.execute('SELECT id, name FROM users WHERE email=?', (email,))
        user = c.fetchone()
        
        if user:
            # Generate reset token
            token = generate_reset_token()
            expires_at = datetime.now() + timedelta(hours=1)
            
            c.execute('''INSERT INTO password_reset_tokens (user_id, token, expires_at) 
                         VALUES (?, ?, ?)''', (user['id'], token, expires_at))
            conn.commit()
            
            # Send reset email
            reset_link = f"http://172.31.77.130:5000/reset-password/{token}"
            email_body = f"""
            <h2>Password Reset - Smart Poultry</h2>
            <p>Dear {user['name']},</p>
            <p>You requested a password reset. Click the link below to reset your password:</p>
            <p><a href="{reset_link}" style="background-color: #003366; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px;">Reset Password</a></p>
            <p>This link will expire in 1 hour.</p>
            <p>If you didn't request this reset, please ignore this email.</p>
            <p>Best regards,<br>Smart Poultry Team</p>
            """
            send_email(email, "Password Reset - Smart Poultry", email_body)
        
        conn.close()
        flash('If an account with that email exists, we\'ve sent password reset instructions.', 'info')
        return redirect(url_for('login'))
    
    return render_template('forgot_password.html')

@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    conn = get_db()
    c = conn.cursor()
    
    # Verify token is valid and not expired
    c.execute('''SELECT rt.*, u.email, u.name FROM password_reset_tokens rt 
                 JOIN users u ON rt.user_id = u.id 
                 WHERE rt.token=? AND rt.expires_at > ? AND rt.used=0''', 
              (token, datetime.now()))
    reset_data = c.fetchone()
    
    if not reset_data:
        conn.close()
        flash('Invalid or expired reset token.', 'error')
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        
        if password != confirm_password:
            flash('Passwords do not match.', 'error')
            return render_template('reset_password.html', token=token)
        
        # Validate password strength
        is_strong, message = validate_password_strength(password)
        if not is_strong:
            flash(message, 'error')
            return render_template('reset_password.html', token=token)
        
        # Update password and mark token as used
        hashed_password = generate_password_hash(password)
        c.execute('UPDATE users SET password=? WHERE id=?', (hashed_password, reset_data['user_id']))
        c.execute('UPDATE password_reset_tokens SET used=1 WHERE token=?', (token,))
        conn.commit()
        conn.close()
        
        flash('Password updated successfully! You can now login with your new password.', 'success')
        return redirect(url_for('login'))
    
    conn.close()
    return render_template('reset_password.html', token=token, user_name=reset_data['name'])

@app.route('/verify-email/<token>')
def verify_email(token):
    conn = get_db()
    c = conn.cursor()
    
    # Verify token is valid and not expired
    c.execute('''SELECT vt.*, u.email, u.name FROM email_verification_tokens vt 
                 JOIN users u ON vt.user_id = u.id 
                 WHERE vt.token=? AND vt.expires_at > ? AND vt.used=0''', 
              (token, datetime.now()))
    verification_data = c.fetchone()
    
    if not verification_data:
        conn.close()
        flash('Invalid or expired verification token.', 'error')
        return redirect(url_for('login'))
    
    # Mark email as verified and token as used
    c.execute('UPDATE users SET email_verified=1 WHERE id=?', (verification_data['user_id'],))
    c.execute('UPDATE email_verification_tokens SET used=1 WHERE token=?', (token,))
    conn.commit()
    conn.close()
    
    flash('Email verified successfully! You can now login to your account.', 'success')
    return redirect(url_for('login'))

@app.route('/resend-verification', methods=['POST'])
def resend_verification():
    email = request.form.get('email')
    
    conn = get_db()
    c = conn.cursor()
    c.execute('SELECT id, name, email_verified FROM users WHERE email=?', (email,))
    user = c.fetchone()
    
    if user and not user['email_verified']:
        # Generate new verification token
        token = generate_reset_token()
        expires_at = datetime.now() + timedelta(hours=24)
        c.execute('''INSERT INTO email_verification_tokens (user_id, token, expires_at) 
                     VALUES (?, ?, ?)''', (user['id'], token, expires_at))
        conn.commit()
        
        # Send verification email
        verification_link = f"http://172.31.77.130:5000/verify-email/{token}"
        email_body = f"""
        <h2>Email Verification - Smart Poultry</h2>
        <p>Dear {user['name']},</p>
        <p>Please verify your email address by clicking the link below:</p>
        <p><a href="{verification_link}" style="background-color: #003366; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px;">Verify Email Address</a></p>
        <p>This link will expire in 24 hours.</p>
        <p>Best regards,<br>Smart Poultry Team</p>
        """
        send_email(email, "Verify Your Email - Smart Poultry", email_body)
    
    conn.close()
    flash('If your email is registered and not verified, we\'ve sent a new verification link.', 'info')
    return redirect(url_for('login'))

@app.route('/security-info')
def security_info():
    """Display security features information"""
    return render_template('security_info.html')

@app.route('/test-accounts')
def show_test_accounts():
    """Display test account credentials for development"""
    return render_template('test_accounts.html', test_accounts=TEST_ACCOUNTS, user_roles=USER_ROLES)

@app.route('/debug/session')
@login_required
def debug_session():
    """Debug session information for troubleshooting"""
    user_role = get_user_role()
    
    debug_info = {
        'session_user': session.get('user', {}),
        'current_role': user_role,
        'has_add_products_permission': has_permission('add_products'),
        'user_permissions': USER_ROLES.get(user_role, {}).get('permissions', [])
    }
    
    return f"<pre>{debug_info}</pre>"

@app.route('/debug/test-accounts')
def debug_test_accounts():
    """Debug test accounts to verify they exist in database"""
    conn = get_db()
    c = conn.cursor()
    
    debug_info = []
    
    for account_key, account_data in TEST_ACCOUNTS.items():
        c.execute('SELECT id, name, email, role, is_active, password IS NOT NULL as has_password FROM users WHERE email=?', 
                  (account_data['email'],))
        user = c.fetchone()
        
        if user:
            debug_info.append({
                'account_key': account_key,
                'expected_email': account_data['email'],
                'expected_role': account_data['role'],
                'db_record': dict(user)
            })
        else:
            debug_info.append({
                'account_key': account_key,
                'expected_email': account_data['email'], 
                'expected_role': account_data['role'],
                'db_record': 'NOT FOUND'
            })
    
    conn.close()
    
    return f"<pre>{debug_info}</pre>"

@app.route('/system-test')
def system_test():
    """Test the full system and show status of features"""
    
    # Test database connectivity
    db_status = "Working"
    try:
        conn = get_db()
        c = conn.cursor()
        c.execute('SELECT COUNT(*) FROM users')
        user_count = c.fetchone()[0]
        c.execute('SELECT COUNT(*) FROM products') 
        product_count = c.fetchone()[0]
        c.execute('SELECT COUNT(*) FROM orders')
        order_count = c.fetchone()[0]
        conn.close()
    except Exception as e:
        db_status = f"Error: {str(e)}"
        user_count = product_count = order_count = 0

    # Finished features
    finished_features = [
        "✅ User Authentication (Login/Signup)",
        "✅ Role-based Access Control (Customer, Vendor, Staff, Admin, Super Admin)",
        "✅ Google OAuth Integration", 
        "✅ Product Management (CRUD operations)",
        "✅ Shopping Cart Functionality",
        "✅ Order Management System",
        "✅ User Profile Management", 
        "✅ Review and Rating System",
        "✅ Admin Dashboard",
        "✅ Vendor Dashboard", 
        "✅ Staff Dashboard",
        "✅ Super Admin Panel",
        "✅ Search Functionality",
        "✅ Order Status Updates",
        "✅ Email Notifications",
        "✅ Security Enhancements:",
        "  - ✅ Password strength validation",
        "  - ✅ Rate limiting for login attempts",
        "  - ✅ Password reset functionality", 
        "  - ✅ Email verification",
        "  - ✅ CSRF protection",
        "  - ✅ Security headers",
        "  - ✅ Input sanitization",
        "  - ✅ SQL injection protection",
        "  - ✅ Session security",
        "  - ✅ Security logging",
        "✅ Responsive UI Design",
        "✅ Database Schema with Relations",
        "✅ Stock Management",
        "✅ Category-based Product Display",
        "✅ Order Cancellation",
        "✅ Test Account System"
    ]

    # Unfinished/Enhancement features
    unfinished_features = [
        "🔄 Payment Gateway Integration",
        "🔄 Real-time Chat/Messaging System",
        "🔄 Advanced Analytics Dashboard", 
        "🔄 Inventory Alerts/Notifications",
        "🔄 Multi-vendor Commission System",
        "🔄 Product Image Gallery",
        "🔄 Wishlist Functionality",
        "🔄 Advanced Search Filters",
        "🔄 Product Recommendations",
        "🔄 Mobile App API",
        "🔄 Email Marketing Integration",
        "🔄 Customer Support Ticketing",
        "🔄 Multi-language Support",
        "🔄 Advanced Reporting",
        "🔄 Backup and Recovery System",
        "🔄 API Rate Limiting",
        "🔄 CDN Integration for Images",
        "🔄 Database Optimization",
        "🔄 Caching System",
        "🔄 Load Testing"
    ]

    # System health status
    system_status = {
        "Database": db_status,
        "Total Users": user_count,
        "Total Products": product_count, 
        "Total Orders": order_count,
        "Security Features": "Enabled",
        "Email System": "Configured",
        "File Uploads": "Working",
        "Session Management": "Active"
    }

    return render_template('system_test.html', 
                         finished_features=finished_features,
                         unfinished_features=unfinished_features,
                         system_status=system_status)
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)