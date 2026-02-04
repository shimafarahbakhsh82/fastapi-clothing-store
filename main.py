# FastAPI with role-based access control

from fastapi import FastAPI, HTTPException, Depends
from db import get_connection
from pydantic import BaseModel
import bcrypt
from jose import jwt, JWTError
import os
from dotenv import load_dotenv
from datetime import datetime, timedelta
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

# Load environment variables
load_dotenv()
JWT_SECRET = os.getenv("JWT_SECRET")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES"))

# Initialize FastAPI app
app = FastAPI()

# -----------------------------
# Security dependencies
# -----------------------------
security = HTTPBearer()

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id: int = payload.get("sub")
        role: str = payload.get("role")
        if user_id is None or role is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return {"user_id": user_id, "role": role}
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

def admin_required(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return current_user

# -----------------------------
# Models
# -----------------------------
class UserCreate(BaseModel):
    first_name: str
    last_name: str
    email: str
    password: str

class UserLogin(BaseModel):
    email: str
    password: str

class OrderCreate(BaseModel):
    product_id: int
    quantity: int

# -----------------------------
# User endpoints
# -----------------------------
@app.post("/users")
def create_user(user: UserCreate):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT customer_id FROM customers WHERE email = %s", (user.email,))
    if cur.fetchone():
        cur.close()
        conn.close()
        raise HTTPException(status_code=400, detail="Email already registered")

    hashed_pw = bcrypt.hashpw(user.password.encode('utf-8'), bcrypt.gensalt())
    cur.execute("""
        INSERT INTO customers (first_name, last_name, email, password, role)
        VALUES (%s, %s, %s, %s, 'customer')
        RETURNING customer_id, first_name, last_name, email, role
    """, (user.first_name, user.last_name, user.email, hashed_pw.decode('utf-8')))
    new_user = cur.fetchone()
    conn.commit()
    cur.close()
    conn.close()

    return {
        "customer_id": new_user[0],
        "first_name": new_user[1],
        "last_name": new_user[2],
        "email": new_user[3],
        "role": new_user[4]
    }

@app.post("/users/login")
def login(user: UserLogin):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT customer_id, password, role FROM customers WHERE email = %s", (user.email,))
    row = cur.fetchone()
    if not row:
        cur.close()
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid email or password")
    customer_id, hashed_pw, role = row
    if not bcrypt.checkpw(user.password.encode('utf-8'), hashed_pw.encode('utf-8')):
        cur.close()
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid email or password")
    expire = datetime.utcnow() + timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {"sub": customer_id, "role": role, "exp": expire}
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    cur.close()
    conn.close()
    return {"access_token": token, "token_type": "bearer"}

# -----------------------------
# Product endpoints
# -----------------------------
@app.get("/products")
def list_products():
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT p.product_id, p.name, c.name, p.price, p.stock
                FROM products p
                JOIN categories c ON p.category_id = c.category_id
            """)
            rows = cur.fetchall()
    return [
        {"product_id": r[0], "product_name": r[1], "category": r[2], "price": r[3], "stock": r[4]}
        for r in rows
    ]

# -----------------------------
# Order endpoints
# -----------------------------
@app.post("/orders")
def create_order(order: OrderCreate, current_user: dict = Depends(get_current_user)):
    customer_id = current_user["user_id"]
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT name, price, stock FROM products WHERE product_id = %s", (order.product_id,))
    product = cur.fetchone()
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    product_name, price, stock = product
    if stock < order.quantity:
        raise HTTPException(status_code=400, detail="Not enough stock")

    cur.execute("INSERT INTO orders (customer_id, order_date) VALUES (%s, NOW()) RETURNING order_id", (customer_id,))
    order_id = cur.fetchone()[0]
    cur.execute("INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (%s, %s, %s, %s)",
                (order_id, order.product_id, order.quantity, price))
    cur.execute("UPDATE products SET stock = stock - %s WHERE product_id = %s", (order.quantity, order.product_id))
    conn.commit()
    cur.close()
    conn.close()

    total_price = price * order.quantity
    return {
        "order_id": order_id,
        "customer_id": customer_id,
        "items": [{"product_id": order.product_id, "product_name": product_name, "price": price,
                   "quantity": order.quantity, "total_price": total_price}],
        "order_total": total_price
    }

@app.get("/orders")
def list_orders(current_user: dict = Depends(get_current_user)):
    customer_id = current_user["user_id"]
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT o.order_id, o.order_date, oi.product_id, p.name, oi.quantity, oi.price
        FROM orders o
        JOIN order_items oi ON o.order_id = oi.order_id
        JOIN products p ON oi.product_id = p.product_id
        WHERE o.customer_id = %s
        ORDER BY o.order_date DESC
    """, (customer_id,))
    rows = cur.fetchall()
    cur.close()
    conn.close()

    orders = {}
    for r in rows:
        order_id, order_date, product_id, product_name, quantity, price = r
        if order_id not in orders:
            orders[order_id] = {"order_id": order_id, "order_date": order_date, "items": [], "order_total": 0}
        total_price = price * quantity
        orders[order_id]["items"].append({
            "product_id": product_id,
            "product_name": product_name,
            "price": price,
            "quantity": quantity,
            "total_price": total_price
        })
        orders[order_id]["order_total"] += total_price

    return list(orders.values())

# -----------------------------
# Admin endpoints
# -----------------------------
@app.delete("/users/{user_id}")
def delete_user(user_id: int, current_user: dict = Depends(admin_required)):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM customers WHERE customer_id = %s", (user_id,))
    conn.commit()
    cur.close()
    conn.close()
    return {"detail": "User deleted"}

# Example: Protect stats endpoints
@app.get("/stats/products")
def product_sales_stats(current_user: dict = Depends(admin_required)):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT p.product_id, p.name AS product_name,
                       SUM(oi.quantity) AS total_sold,
                       SUM(oi.quantity * p.price) AS total_revenue
                FROM products p
                JOIN order_items oi ON p.product_id = oi.product_id
                GROUP BY p.product_id, p.name
                ORDER BY total_revenue DESC
            """)
            rows = cur.fetchall()
    return [{"product_id": r[0], "product_name": r[1], "total_sold": r[2], "total_revenue": float(r[3])} for r in rows]

@app.get("/stats/categories")
def category_sales_stats(current_user: dict = Depends(admin_required)):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT c.category_id, c.name AS category_name,
                       SUM(oi.quantity) AS total_sold,
                       SUM(oi.quantity * p.price) AS total_revenue
                FROM categories c
                JOIN products p ON c.category_id = p.category_id
                JOIN order_items oi ON p.product_id = oi.product_id
                GROUP BY c.category_id, c.name
                ORDER BY total_revenue DESC
            """)
            rows = cur.fetchall()
    return [{"category_id": r[0], "category_name": r[1], "total_sold": r[2], "total_revenue": float(r[3])} for r in rows]

@app.get("/stats/customers")
def user_statistics(current_user: dict = Depends(admin_required)):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT c.customer_id, CONCAT(c.first_name, ' ', c.last_name) AS customer_name,
               COUNT(DISTINCT o.order_id) AS order_count,
               SUM(oi.quantity * p.price) AS total_spent
        FROM customers c
        JOIN orders o ON c.customer_id = o.customer_id
        JOIN order_items oi ON o.order_id = oi.order_id
        JOIN products p ON oi.product_id = p.product_id
        GROUP BY c.customer_id, c.first_name, c.last_name
        ORDER BY total_spent DESC
    """)
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return [{"customer_id": r[0], "customer_name": r[1], "order_count": int(r[2]), "total_spent": float(r[3])} for r in rows]
