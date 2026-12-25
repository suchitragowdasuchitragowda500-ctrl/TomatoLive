
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer
from datetime import datetime, timedelta, timezone
from pydantic import BaseModel, Field
from pwdlib import PasswordHash
from dotenv import load_dotenv
import psycopg
import os
import jwt

from database import get_connection
from redis_client import test_redis

# Load environment variables
load_dotenv()

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

if not JWT_SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY is missing from .env file")

app = FastAPI(
    title="Tomato Live API",
    description="Backend for Tomato Live food delivery application",
    version="1.0.0"
)

password_hash = PasswordHash.recommended()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: str
    password: str = Field(min_length=8)
class CreateRiderRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: str
    password: str = Field(min_length=8)

class LoginRequest(BaseModel):
    email: str
    password: str

# Create JWT access token
def create_access_token(user_id):
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = {
        "sub": str(user_id),
        "exp": expire
    }

    return jwt.encode(
        payload,
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM
    )

# Verify JWT access token
def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM]
        )

        user_id = payload.get("sub")

        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )

    with get_connection() as conn:
        user = conn.execute(
            """
            SELECT id, name, email, role
            FROM users
            WHERE id = %s
            """,
            (int(user_id),)
        ).fetchone()

    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    return user


def require_admin(current_user=Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Admin access required"
        )

    return current_user
@app.get("/me")
def read_current_user(current_user=Depends(get_current_user)):
    return {
        "message": "Authenticated user",
        "user": current_user
    }

@app.get("/")
def home():
    return {
        "message": "Welcome to Tomato Live Backend!",
        "status": "Running",
        "time": datetime.now().isoformat()
    }

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "application": "Tomato Live"
    }

@app.get("/db-test")
def database_test():
    with get_connection() as conn:
        result = conn.execute(
            "SELECT current_database() AS database"
        ).fetchone()

    return {
        "status": "connected",
        "database": result["database"]
    }

@app.get("/redis-test")
def redis_test():
    return {
        "status": "connected",
        "redis": test_redis()
    }

@app.post("/register", status_code=201)
def register(user: RegisterRequest):
    hashed_password = password_hash.hash(user.password)

    try:
        with get_connection() as conn:
            result = conn.execute(
                """
                INSERT INTO users (name, email, password)
                VALUES (%s, %s, %s)
                RETURNING id, name, email, created_at
                """,
                (user.name, user.email, hashed_password)
            ).fetchone()

        return {
            "message": "Registration successful",
            "user": result
        }

    except psycopg.errors.UniqueViolation:
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

@app.post("/login")
def login(user: LoginRequest):
    with get_connection() as conn:
        result = conn.execute(
            """
            SELECT id, name, email, password
            FROM users
            WHERE email = %s
            """,
            (user.email,)
        ).fetchone()

    if not result:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    if not password_hash.verify(
        user.password,
        result["password"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    access_token = create_access_token(result["id"])

    return {
        "message": "Login successful",
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": {
            "id": result["id"],
            "name": result["name"],
            "email": result["email"]
        }
    }

class OrderItemRequest(BaseModel):
    item_name: str = Field(min_length=1, max_length=150)
    quantity: int = Field(gt=0)
    unit_price: float = Field(gt=0)


class CreateOrderRequest(BaseModel):
    restaurant_id: int
    delivery_address: str = Field(min_length=5, max_length=255)
    items: list[OrderItemRequest] = Field(min_length=1)


@app.post("/orders", status_code=201)
def create_order(
    order: CreateOrderRequest,
    current_user=Depends(get_current_user)
):
    from decimal import Decimal

    total_amount = sum(
        Decimal(str(item.unit_price)) * item.quantity
        for item in order.items
    )

    with get_connection() as conn:

        restaurant = conn.execute(
            "SELECT id, is_open FROM restaurants WHERE id = %s",
            (order.restaurant_id,)
        ).fetchone()

        if not restaurant:
            raise HTTPException(
                status_code=404,
                detail="Restaurant not found"
            )

        if not restaurant["is_open"]:
            raise HTTPException(
                status_code=400,
                detail="Restaurant is closed"
            )

        new_order = conn.execute(
            """
            INSERT INTO orders
            (user_id, restaurant_id, total_amount, status,
             delivery_address)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id, user_id, restaurant_id,
                      total_amount, status, delivery_address
            """,
            (
                current_user["id"],
                order.restaurant_id,
                total_amount,
                "placed",
                order.delivery_address
            )
        ).fetchone()

        for item in order.items:
            conn.execute(
                """
                INSERT INTO order_items
                (order_id, item_name, quantity, unit_price)
                VALUES (%s, %s, %s, %s)
                """,
                (
                    new_order["id"],
                    item.item_name,
                    item.quantity,
                    Decimal(str(item.unit_price))
                )
            )

    return {
        "message": "Order created successfully",
        "order": new_order
    }


@app.get("/orders")
def get_my_orders(current_user=Depends(get_current_user)):
    with get_connection() as conn:
        orders = conn.execute(
            """
            SELECT id, restaurant_id, total_amount,
                   status, delivery_address, created_at
            FROM orders
            WHERE user_id = %s
            ORDER BY created_at DESC
            """,
            (current_user["id"],)
        ).fetchall()

    return {
        "message": "Your orders retrieved successfully",
        "orders": orders
    }



@app.get("/orders/{order_id}")
def get_order_details(
    order_id: int,
    current_user=Depends(get_current_user)
):
    with get_connection() as conn:
        order = conn.execute(
            """
            SELECT id, restaurant_id, total_amount,
                   status, delivery_address, created_at
            FROM orders
            WHERE id = %s AND user_id = %s
            """,
            (order_id, current_user["id"])
        ).fetchone()

        if not order:
            raise HTTPException(
                status_code=404,
                detail="Order not found"
            )

        items = conn.execute(
            """
            SELECT item_name, quantity, unit_price
            FROM order_items
            WHERE order_id = %s
            """,
            (order_id,)
        ).fetchall()

    return {
        "message": "Order details retrieved successfully",
        "order": order,
        "items": items
    }

@app.patch("/orders/{order_id}/cancel")
def cancel_order(
    order_id: int,
   current_user=Depends(get_current_user)
):
    with get_connection() as conn:
        order = conn.execute(
            """
            SELECT id, status
            FROM orders
            WHERE id = %s AND user_id = %s
            """,
            (order_id, current_user["id"])
        ).fetchone()

        if not order:
            raise HTTPException(
                status_code=404,
                detail="Order not found"
            )

        if order["status"] == "cancelled":
            raise HTTPException(
                status_code=400,
                detail="Order is already cancelled"
            )

        conn.execute(
            """
            UPDATE orders
            SET status = 'cancelled'
            WHERE id = %s AND user_id = %s
            """,
            (order_id, current_user["id"])
        )

    return {
        "message": "Order cancelled successfully",
        "order_id": order_id,
        "status": "cancelled"
    }

class UpdateOrderStatusRequest(BaseModel):
    status: str


@app.patch("/orders/{order_id}/status")
def update_order_status(
    order_id: int,
    request: UpdateOrderStatusRequest,
    current_user=Depends(require_admin)
):
    allowed_statuses = [
        "confirmed",
        "preparing",
        "out_for_delivery",
        "delivered"
    ]

    if request.status not in allowed_statuses:
        raise HTTPException(
            status_code=400,
            detail="Invalid order status"
        )

    with get_connection() as conn:
        order = conn.execute(
            """
            SELECT id, status
            FROM orders
            WHERE id = %s
            """,
            (order_id,)
        ).fetchone()

        if not order:
            raise HTTPException(
                status_code=404,
                detail="Order not found"
            )

        conn.execute(
            """
            UPDATE orders
            SET status = %s
            WHERE id = %s
            """,
            (request.status, order_id)
        )

    return {
        "message": "Order status updated successfully",
        "order_id": order_id,
        "status": request.status
    }
    
    
@app.get("/restaurants")
def get_restaurants(current_user=Depends(get_current_user)):
    with get_connection() as conn:
        restaurants = conn.execute(
            """
            SELECT id, name, location, is_open, created_at
            FROM restaurants
            ORDER BY id
            """
        ).fetchall()

    return {
        "message": "Restaurants retrieved successfully",
        "restaurants": restaurants
    }


class CreateRestaurantRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    location: str = Field(min_length=2, max_length=200)


@app.post("/restaurants", status_code=201)
def create_restaurant(
    restaurant: CreateRestaurantRequest,
    current_user=Depends(require_admin)
):
    with get_connection() as conn:
        new_restaurant = conn.execute(
            """
            INSERT INTO restaurants (name, location, is_open)
            VALUES (%s, %s, TRUE)
            RETURNING id, name, location, is_open, created_at
            """,
            (restaurant.name, restaurant.location)
        ).fetchone()

    return {
        "message": "Restaurant created successfully",
        "restaurant": new_restaurant
    }
class UpdateRestaurantRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=100)
    location: str | None = Field(default=None, min_length=2, max_length=200)
    is_open: bool | None = None
    
@app.patch("/restaurants/{restaurant_id}")
def update_restaurant(
    restaurant_id: int,
    request: UpdateRestaurantRequest,
    current_user=Depends(require_admin)
):
    with get_connection() as conn:
        restaurant = conn.execute(
            """
            SELECT id, name, location, is_open
            FROM restaurants
            WHERE id = %s
            """,
            (restaurant_id,)
        ).fetchone()

        if not restaurant:
            raise HTTPException(
                status_code=404,
                detail="Restaurant not found"
            )

        name = request.name if request.name is not None else restaurant["name"]
        location = request.location if request.location is not None else restaurant["location"]
        is_open = request.is_open if request.is_open is not None else restaurant["is_open"]

        updated = conn.execute(
            """
            UPDATE restaurants
            SET name = %s, location = %s, is_open = %s
            WHERE id = %s
            RETURNING id, name, location, is_open, created_at
            """,
            (name, location, is_open, restaurant_id)
        ).fetchone()

    return {
        "message": "Restaurant updated successfully",
        "restaurant": updated
    }
    
class CreateMenuItemRequest(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    description: str | None = None
    price: float = Field(gt=0)


class UpdateMenuItemRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = None
    price: float | None = Field(default=None, gt=0)
    is_available: bool | None = None
    
    
@app.post("/restaurants/{restaurant_id}/menu", status_code=201)
def create_menu_item(
    restaurant_id: int,
    item: CreateMenuItemRequest,
    current_user=Depends(require_admin)
):
    with get_connection() as conn:
        restaurant = conn.execute(
            "SELECT id FROM restaurants WHERE id = %s",
            (restaurant_id,)
        ).fetchone()

        if not restaurant:
            raise HTTPException(
                status_code=404,
                detail="Restaurant not found"
            )

        new_item = conn.execute(
            """
            INSERT INTO menu_items
            (restaurant_id, name, description, price)
            VALUES (%s, %s, %s, %s)
            RETURNING id, restaurant_id, name, description, price,
                      is_available, created_at
            """,
            (restaurant_id, item.name, item.description, item.price)
        ).fetchone()

    return {
        "message": "Menu item created successfully",
        "item": new_item
    }
    
@app.get("/restaurants/{restaurant_id}/menu")
def get_restaurant_menu(
    restaurant_id: int,
    current_user=Depends(get_current_user)
):
    with get_connection() as conn:
        restaurant = conn.execute(
            "SELECT id FROM restaurants WHERE id = %s",
            (restaurant_id,)
        ).fetchone()

        if not restaurant:
            raise HTTPException(
                status_code=404,
                detail="Restaurant not found"
            )

        items = conn.execute(
            """
            SELECT id, restaurant_id, name, description, price,
                   is_available, created_at
            FROM menu_items
            WHERE restaurant_id = %s
            ORDER BY id
            """,
            (restaurant_id,)
        ).fetchall()

    return {
        "message": "Menu retrieved successfully",
        "items": items
    }
    
@app.patch("/menu/{item_id}")
def update_menu_item(
    item_id: int,
    item: UpdateMenuItemRequest,
    current_user=Depends(require_admin)
):
    update_data = item.model_dump(exclude_unset=True)

    if not update_data:
        raise HTTPException(
            status_code=400,
            detail="No fields provided for update"
        )

    with get_connection() as conn:
        existing_item = conn.execute(
            "SELECT id FROM menu_items WHERE id = %s",
            (item_id,)
        ).fetchone()

        if not existing_item:
            raise HTTPException(
                status_code=404,
                detail="Menu item not found"
            )

        updated_item = conn.execute(
            """
            UPDATE menu_items
            SET name = COALESCE(%s, name),
                description = COALESCE(%s, description),
                price = COALESCE(%s, price),
                is_available = COALESCE(%s, is_available)
            WHERE id = %s
            RETURNING id, restaurant_id, name, description,
                      price, is_available, created_at
            """,
            (
                update_data.get("name"),
                update_data.get("description"),
                update_data.get("price"),
                update_data.get("is_available"),
                item_id
            )
        ).fetchone()

    return {
        "message": "Menu item updated successfully",
        "item": updated_item
    }
    
@app.delete("/menu/{item_id}")
def delete_menu_item(
    item_id: int,
    current_user=Depends(require_admin)
):
    with get_connection() as conn:
        existing_item = conn.execute(
            "SELECT id FROM menu_items WHERE id = %s",
            (item_id,)
        ).fetchone()

        if not existing_item:
            raise HTTPException(
                status_code=404,
                detail="Menu item not found"
            )

        conn.execute(
            "DELETE FROM menu_items WHERE id = %s",
            (item_id,)
        )

    return {
        "message": "Menu item deleted successfully",
        "item_id": item_id
    }
    

class AssignRiderRequest(BaseModel):
    rider_id: int = Field(gt=0)

@app.post("/admin/riders", status_code=201)
def register_rider(
    rider: CreateRiderRequest,
    current_user=Depends(require_admin)
):
    hashed_password = password_hash.hash(rider.password)

    try:
        with get_connection() as conn:
            result = conn.execute(
                """
                INSERT INTO users (name, email, password, role)
                VALUES (%s, %s, %s, 'rider')
                RETURNING id, name, email, role, created_at
                """,
                (rider.name, rider.email, hashed_password)
            ).fetchone()

        return {
            "message": "Delivery partner registered successfully",
            "rider": result
        }

    except psycopg.errors.UniqueViolation:
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )
        
@app.get("/admin/riders")
def get_riders(
    current_user=Depends(require_admin)
):
    with get_connection() as conn:
        riders = conn.execute(
            """
            SELECT id, name, email, created_at
            FROM users
            WHERE role = 'rider'
            ORDER BY id
            """
        ).fetchall()

    return {
        "message": "Delivery partners retrieved successfully",
        "riders": riders
    }
    
    
@app.get("/rider/orders")
def get_rider_orders(current_user=Depends(get_current_user)):

    if current_user["role"] != "rider":
        raise HTTPException(
            status_code=403,
            detail="Only delivery partners can access this"
        )

    with get_connection() as conn:
        orders = conn.execute(
            """
            SELECT id, restaurant_id, total_amount,
                   status, delivery_address, created_at
            FROM orders
            WHERE assigned_rider_id = %s
            ORDER BY created_at DESC
            """,
            (current_user["id"],)
        ).fetchall()

    return {
        "message": "Assigned orders retrieved successfully",
        "orders": orders
    }


@app.patch("/admin/orders/{order_id}/assign-rider")
def assign_rider(
    order_id: int,
    request: AssignRiderRequest,
    current_user=Depends(require_admin)
):
    with get_connection() as conn:
        rider = conn.execute(
            """
            SELECT id
            FROM users
            WHERE id = %s AND role = 'rider'
            """,
            (request.rider_id,)
        ).fetchone()

        if not rider:
            raise HTTPException(
                status_code=404,
                detail="Delivery partner not found"
            )

        order = conn.execute(
            """
            SELECT id
            FROM orders
            WHERE id = %s
            """,
            (order_id,)
        ).fetchone()

        if not order:
            raise HTTPException(
                status_code=404,
                detail="Order not found"
            )

        conn.execute(
            """
            UPDATE orders
            SET assigned_rider_id = %s
            WHERE id = %s
            """,
            (request.rider_id, order_id)
        )

    return {
        "message": "Delivery partner assigned successfully",
        "order_id": order_id,
        "rider_id": request.rider_id
    }
    
   
