"""Send only aggregate counts; never send traffic data or credentials to logs."""

import os, smtplib, ssl, httpx
from email.message import EmailMessage


def send(count):
    msg = f"SentinelForge: {count} critical flow signals in a new batch. Review the console."
    env = os.getenv
    jobs = {}
    url = env("SF_DISCORD_URL", "")
    if url.startswith("https://discord.com/api/webhooks/"):
        jobs["discord"] = lambda: httpx.post(
            url, json={"content": msg}, timeout=6
        ).raise_for_status()
    if env("SF_BOT_TOKEN") and env("SF_CHAT_ID"):
        jobs["telegram"] = lambda: httpx.post(
            "https://api.telegram.org/bot" + env("SF_BOT_TOKEN") + "/sendMessage",
            json={"chat_id": env("SF_CHAT_ID"), "text": msg},
            timeout=6,
        ).raise_for_status()

    def email():
        note = EmailMessage()
        note["Subject"] = "SentinelForge critical signals"
        note["From"] = env("SF_SMTP_USER")
        note["To"] = env("SF_EMAIL_TO")
        note.set_content(msg)
        with smtplib.SMTP_SSL(
            env("SF_SMTP_HOST"), 465, context=ssl.create_default_context(), timeout=8
        ) as s:
            s.login(env("SF_SMTP_USER"), env("SF_SMTP_PASSWORD"))
            s.send_message(note)

    if env("SF_SMTP_HOST"):
        jobs["email"] = email
    for name, fn in jobs.items():
        try:
            fn()
        except Exception:
            print(name + " notification failed")
