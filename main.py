"""
Discord Restore Bot System
Combines FastAPI OAuth2 web server with Discord.py bot
"""

import asyncio
import aiosqlite
import httpx
import discord
from discord import app_commands
from discord.ext import commands
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import RedirectResponse, HTMLResponse
from dotenv import load_dotenv
from datetime import datetime, timezone
from urllib.parse import urlencode
from contextlib import asynccontextmanager
import os
import logging

# Load environment variables
load_dotenv()

# Configuration
TOKEN = os.getenv("TOKEN")
CLIENT_ID = os.getenv("CLIENT_ID")
CLIENT_SECRET = os.getenv("CLIENT_SECRET")
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://localhost:8000/callback")
GUILD_ID = int(os.getenv("GUILD_ID", "0"))
VPN_API_KEY = os.getenv("VPN_API_KEY", "")
DATABASE_PATH = os.getenv("DATABASE_PATH", "users.db")

# Discord OAuth2 URLs
DISCORD_API_BASE = "https://discord.com/api/v10"
DISCORD_OAUTH2_URL = "https://discord.com/api/oauth2/authorize"
DISCORD_TOKEN_URL = "https://discord.com/api/oauth2/token"

# Logging setup
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# OAuth2 scopes
SCOPES = "identify guilds.join"


# ==================== Database Functions ====================

async def init_database():
    """Initialize SQLite database with required table."""
    async with aiosqlite.connect(DATABASE_PATH) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                discord_id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                access_token TEXT NOT NULL,
                refresh_token TEXT NOT NULL,
                ip TEXT,
                is_vpn BOOLEAN DEFAULT FALSE,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        await db.commit()
    logger.info("Database initialized successfully")


async def save_user(discord_id: str, username: str, access_token: str, 
                    refresh_token: str, ip: str, is_vpn: bool):
    """Save or update user in database."""
    async with aiosqlite.connect(DATABASE_PATH) as db:
        await db.execute("""
            INSERT OR REPLACE INTO users 
            (discord_id, username, access_token, refresh_token, ip, is_vpn, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (discord_id, username, access_token, refresh_token, ip, is_vpn, 
              datetime.now(timezone.utc).isoformat()))
        await db.commit()
    logger.info(f"User {username} ({discord_id}) saved to database")


async def get_all_users():
    """Fetch all users from database."""
    async with aiosqlite.connect(DATABASE_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM users") as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def update_user_tokens(discord_id: str, access_token: str, refresh_token: str):
    """Update user's access and refresh tokens."""
    async with aiosqlite.connect(DATABASE_PATH) as db:
        await db.execute("""
            UPDATE users SET access_token = ?, refresh_token = ?, timestamp = ?
            WHERE discord_id = ?
        """, (access_token, refresh_token, datetime.now(timezone.utc).isoformat(), discord_id))
        await db.commit()


# ==================== VPN Check Function ====================

async def check_vpn(ip: str) -> bool:
    """
    Check if IP is a VPN using a VPN detection API.
    Uses ipapi.is as the VPN detection service.
    Returns True if VPN detected, False otherwise.
    """
    if not ip or ip in ("127.0.0.1", "localhost", "::1"):
        return False
    
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Using ipapi.is for VPN detection (free tier available)
            # Alternative APIs: ipinfo.io, ip-api.com, proxycheck.io
            if VPN_API_KEY:
                url = f"https://api.ipapi.is/?q={ip}&key={VPN_API_KEY}"
            else:
                url = f"https://api.ipapi.is/?q={ip}"
            
            response = await client.get(url)
            
            if response.status_code == 200:
                data = response.json()
                # Check various VPN/proxy indicators
                is_vpn = data.get("is_vpn", False)
                is_proxy = data.get("is_proxy", False)
                is_datacenter = data.get("is_datacenter", False)
                is_tor = data.get("is_tor", False)
                
                return any([is_vpn, is_proxy, is_datacenter, is_tor])
    except Exception as e:
        logger.error(f"VPN check failed for IP {ip}: {e}")
    
    return False


# ==================== Token Refresh Function ====================

async def refresh_access_token(refresh_token: str) -> dict | None:
    """Refresh Discord access token using refresh token."""
    async with httpx.AsyncClient() as client:
        try:
            response = await client.post(
                DISCORD_TOKEN_URL,
                data={
                    "client_id": CLIENT_ID,
                    "client_secret": CLIENT_SECRET,
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"}
            )
            
            if response.status_code == 200:
                return response.json()
            else:
                logger.error(f"Token refresh failed: {response.text}")
                return None
        except Exception as e:
            logger.error(f"Token refresh error: {e}")
            return None


# ==================== Discord Bot Setup ====================

intents = discord.Intents.default()
intents.members = True
intents.guilds = True

bot = commands.Bot(command_prefix="!", intents=intents)


@bot.event
async def on_ready():
    """Called when bot is ready."""
    logger.info(f"Bot logged in as {bot.user} (ID: {bot.user.id})")
    try:
        synced = await bot.tree.sync()
        logger.info(f"Synced {len(synced)} command(s)")
    except Exception as e:
        logger.error(f"Failed to sync commands: {e}")


@bot.tree.command(name="restore", description="Restore all users from backup database")
@app_commands.checks.has_permissions(administrator=True)
async def restore_command(interaction: discord.Interaction):
    """Admin-only command to restore all users to the server."""
    await interaction.response.defer(ephemeral=True)
    
    guild_id = interaction.guild_id
    if not guild_id:
        await interaction.followup.send("This command must be used in a server!", ephemeral=True)
        return
    
    users = await get_all_users()
    
    if not users:
        await interaction.followup.send("No users found in the database!", ephemeral=True)
        return
    
    success_count = 0
    failed_count = 0
    refreshed_count = 0
    
    status_message = await interaction.followup.send(
        f"Starting restore process for {len(users)} users...", 
        ephemeral=True
    )
    
    async with httpx.AsyncClient() as client:
        for user in users:
            discord_id = user["discord_id"]
            access_token = user["access_token"]
            refresh_token = user["refresh_token"]
            username = user["username"]
            
            # Try to add user to guild
            success = await add_user_to_guild(
                client, guild_id, discord_id, access_token
            )
            
            # If failed, try refreshing the token
            if not success and refresh_token:
                new_tokens = await refresh_access_token(refresh_token)
                if new_tokens:
                    access_token = new_tokens["access_token"]
                    new_refresh_token = new_tokens.get("refresh_token", refresh_token)
                    
                    # Update tokens in database
                    await update_user_tokens(discord_id, access_token, new_refresh_token)
                    refreshed_count += 1
                    
                    # Retry with new token
                    success = await add_user_to_guild(
                        client, guild_id, discord_id, access_token
                    )
            
            if success:
                success_count += 1
                logger.info(f"Successfully restored user {username} ({discord_id})")
            else:
                failed_count += 1
                logger.warning(f"Failed to restore user {username} ({discord_id})")
            
            # Update status every 10 users
            if (success_count + failed_count) % 10 == 0:
                try:
                    await status_message.edit(
                        content=f"Progress: {success_count + failed_count}/{len(users)} users processed..."
                    )
                except:
                    pass
    
    await status_message.edit(
        content=f"✅ Restore complete!\n"
                f"• Successfully restored: {success_count}\n"
                f"• Failed: {failed_count}\n"
                f"• Tokens refreshed: {refreshed_count}"
    )


async def add_user_to_guild(client: httpx.AsyncClient, guild_id: int, 
                            user_id: str, access_token: str) -> bool:
    """
    Add a user to the guild using Discord API.
    Handles rate limiting with exponential backoff.
    """
    url = f"{DISCORD_API_BASE}/guilds/{guild_id}/members/{user_id}"
    headers = {
        "Authorization": f"Bot {TOKEN}",
        "Content-Type": "application/json"
    }
    body = {"access_token": access_token}
    
    max_retries = 5
    retry_delay = 1
    
    for attempt in range(max_retries):
        try:
            response = await client.put(url, headers=headers, json=body)
            
            # 201 = User added, 204 = User already in guild
            if response.status_code in (201, 204):
                return True
            
            # Rate limited
            if response.status_code == 429:
                retry_after = response.json().get("retry_after", retry_delay)
                logger.warning(f"Rate limited. Waiting {retry_after} seconds...")
                await asyncio.sleep(retry_after)
                retry_delay *= 2
                continue
            
            # Token invalid/expired
            if response.status_code == 401:
                logger.warning(f"Invalid token for user {user_id}")
                return False
            
            # Other errors
            logger.error(f"Failed to add user {user_id}: {response.status_code} - {response.text}")
            return False
            
        except Exception as e:
            logger.error(f"Error adding user {user_id}: {e}")
            if attempt < max_retries - 1:
                await asyncio.sleep(retry_delay)
                retry_delay *= 2
            else:
                return False
    
    return False


@restore_command.error
async def restore_error(interaction: discord.Interaction, error):
    """Handle errors for restore command."""
    if isinstance(error, app_commands.MissingPermissions):
        await interaction.response.send_message(
            "❌ You need Administrator permission to use this command!",
            ephemeral=True
        )
    else:
        logger.error(f"Restore command error: {error}")
        await interaction.response.send_message(
            f"❌ An error occurred: {str(error)}",
            ephemeral=True
        )


# ==================== FastAPI Setup ====================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """FastAPI lifespan handler for startup/shutdown events."""
    # Startup
    await init_database()
    
    # Start Discord bot in background
    asyncio.create_task(bot.start(TOKEN))
    logger.info("Discord bot starting...")
    
    yield
    
    # Shutdown
    await bot.close()
    logger.info("Discord bot closed")


app = FastAPI(
    title="Discord Restore Bot",
    description="OAuth2 backup system for Discord servers",
    version="1.0.0",
    lifespan=lifespan
)


def get_client_ip(request: Request) -> str:
    """Extract client IP from request, handling proxies."""
    # Check for forwarded headers (reverse proxy)
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip
    
    # Fallback to direct client
    return request.client.host if request.client else "unknown"


@app.get("/", response_class=HTMLResponse)
async def home():
    """Home page with verify button."""
    oauth_url = f"{DISCORD_OAUTH2_URL}?" + urlencode({
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "scope": SCOPES
    })
    
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Discord Verification</title>
        <style>
            body {{
                font-family: 'Segoe UI', Arial, sans-serif;
                background: linear-gradient(135deg, #5865F2 0%, #7289DA 100%);
                min-height: 100vh;
                display: flex;
                justify-content: center;
                align-items: center;
                margin: 0;
            }}
            .container {{
                background: white;
                padding: 40px;
                border-radius: 16px;
                box-shadow: 0 10px 40px rgba(0,0,0,0.2);
                text-align: center;
                max-width: 400px;
            }}
            h1 {{
                color: #2c2f33;
                margin-bottom: 20px;
            }}
            p {{
                color: #72767d;
                margin-bottom: 30px;
            }}
            .verify-btn {{
                background: #5865F2;
                color: white;
                padding: 15px 40px;
                border: none;
                border-radius: 8px;
                font-size: 16px;
                cursor: pointer;
                text-decoration: none;
                display: inline-block;
                transition: background 0.3s;
            }}
            .verify-btn:hover {{
                background: #4752C4;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🔐 Server Verification</h1>
            <p>Click the button below to verify your Discord account and gain access to the server.</p>
            <a href="{oauth_url}" class="verify-btn">Verify with Discord</a>
        </div>
    </body>
    </html>
    """


@app.get("/callback")
async def oauth_callback(request: Request, code: str = None, error: str = None):
    """Handle OAuth2 callback from Discord."""
    if error:
        raise HTTPException(status_code=400, detail=f"OAuth error: {error}")
    
    if not code:
        raise HTTPException(status_code=400, detail="No authorization code provided")
    
    # Capture client IP
    client_ip = get_client_ip(request)
    
    async with httpx.AsyncClient() as client:
        # Exchange code for tokens
        token_response = await client.post(
            DISCORD_TOKEN_URL,
            data={
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        
        if token_response.status_code != 200:
            logger.error(f"Token exchange failed: {token_response.text}")
            raise HTTPException(status_code=400, detail="Failed to exchange authorization code")
        
        tokens = token_response.json()
        access_token = tokens["access_token"]
        refresh_token = tokens["refresh_token"]
        
        # Get user info
        user_response = await client.get(
            f"{DISCORD_API_BASE}/users/@me",
            headers={"Authorization": f"Bearer {access_token}"}
        )
        
        if user_response.status_code != 200:
            logger.error(f"User fetch failed: {user_response.text}")
            raise HTTPException(status_code=400, detail="Failed to fetch user information")
        
        user_data = user_response.json()
        discord_id = user_data["id"]
        username = user_data.get("username", "Unknown")
    
    # Check for VPN
    is_vpn = await check_vpn(client_ip)
    
    # Save user to database
    await save_user(
        discord_id=discord_id,
        username=username,
        access_token=access_token,
        refresh_token=refresh_token,
        ip=client_ip,
        is_vpn=is_vpn
    )
    
    # Optional: Auto-add user to guild if GUILD_ID is set
    if GUILD_ID:
        async with httpx.AsyncClient() as client:
            await add_user_to_guild(client, GUILD_ID, discord_id, access_token)
    
    return HTMLResponse(f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Verification Complete</title>
        <style>
            body {{
                font-family: 'Segoe UI', Arial, sans-serif;
                background: linear-gradient(135deg, #43B581 0%, #3CA374 100%);
                min-height: 100vh;
                display: flex;
                justify-content: center;
                align-items: center;
                margin: 0;
            }}
            .container {{
                background: white;
                padding: 40px;
                border-radius: 16px;
                box-shadow: 0 10px 40px rgba(0,0,0,0.2);
                text-align: center;
                max-width: 400px;
            }}
            h1 {{
                color: #43B581;
                margin-bottom: 20px;
            }}
            p {{
                color: #72767d;
            }}
            .username {{
                font-weight: bold;
                color: #2c2f33;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>✅ Verification Complete!</h1>
            <p>Welcome, <span class="username">{username}</span>!</p>
            <p>Your account has been verified. You can close this window.</p>
        </div>
    </body>
    </html>
    """)


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "bot_ready": bot.is_ready() if bot else False,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/stats")
async def get_stats():
    """Get database statistics (admin endpoint)."""
    users = await get_all_users()
    vpn_count = sum(1 for u in users if u.get("is_vpn"))
    
    return {
        "total_users": len(users),
        "vpn_users": vpn_count,
        "non_vpn_users": len(users) - vpn_count
    }


# ==================== Main Entry Point ====================

if __name__ == "__main__":
    import uvicorn
    
    if not TOKEN:
        logger.error("TOKEN environment variable is not set!")
        exit(1)
    
    if not CLIENT_ID or not CLIENT_SECRET:
        logger.error("CLIENT_ID and CLIENT_SECRET must be set!")
        exit(1)
    
    logger.info("Starting Discord Restore Bot System...")
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=False,
        log_level="info"
    )
