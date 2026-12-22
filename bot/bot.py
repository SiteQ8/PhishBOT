#!/usr/bin/env python3
"""
PhishBOT for Telegram: sends links and messages to the API and answers with the verdict.

Usage:
  1. Set environment variables (see .env.example)
  2. pip install -r requirements.txt
  3. python bot.py
"""

import os
import re
import logging
import asyncio
import aiohttp
from datetime import datetime
from telegram import (
    Update, InlineKeyboardButton, InlineKeyboardMarkup, BotCommand
)
from telegram.ext import (
    Application, CommandHandler, MessageHandler, CallbackQueryHandler,
    ContextTypes, filters
)

# ── Configuration ─────────────────────────────────────────────────────────────

TELEGRAM_TOKEN = os.getenv('TELEGRAM_TOKEN', '')
API_BASE_URL   = os.getenv('API_BASE_URL', 'http://localhost:3001')
ADMIN_IDS      = set(int(x) for x in os.getenv('ADMIN_IDS', '').split(',') if x.strip())
AUTO_SCAN      = os.getenv('AUTO_SCAN', 'true').lower() == 'true'

logging.basicConfig(
    format='%(asctime)s | %(levelname)-8s | %(name)s | %(message)s',
    level=logging.INFO
)
log = logging.getLogger('PhishBOT')

# ── Verdict helpers ───────────────────────────────────────────────────────────

def verdict_badge(verdict: str, score: int) -> str:
    return f"*{verdict.capitalize()}*, {score} of 100"

def signals_text(signals: list) -> str:
    if not signals:
        return '_Nothing suspicious was found_'
    lines = []
    for s in signals[:8]:
        pts  = s.get('score', 0)
        lines.append(f"+{pts} `{s['signal']}`")
    if len(signals) > 8:
        lines.append(f'_and {len(signals) - 8} more_')
    return '\n'.join(lines)

# ── API client ────────────────────────────────────────────────────────────────

async def api_scan(text: str, input_type: str = 'auto', source: str = None) -> dict | None:
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                f'{API_BASE_URL}/api/scan',
                json={ 'input': text, 'type': input_type, 'source': source },
                timeout=aiohttp.ClientTimeout(total=10)
            ) as r:
                return await r.json()
    except Exception as e:
        log.error(f'Scan API error: {e}')
        return None

async def api_add_keyword(keyword: str, category: str = 'general', severity: str = 'medium') -> dict | None:
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                f'{API_BASE_URL}/api/keywords',
                json={ 'keyword': keyword, 'category': category, 'severity': severity },
                timeout=aiohttp.ClientTimeout(total=10)
            ) as r:
                return await r.json()
    except Exception as e:
        log.error(f'Keyword API error: {e}')
        return None

async def api_list_keywords(limit: int = 20) -> list | None:
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(
                f'{API_BASE_URL}/api/keywords',
                timeout=aiohttp.ClientTimeout(total=10)
            ) as r:
                data = await r.json()
                return data['keywords'][:limit]
    except Exception as e:
        log.error(f'Keyword list error: {e}')
        return None

async def api_summary() -> dict | None:
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(
                f'{API_BASE_URL}/api/logs/summary',
                timeout=aiohttp.ClientTimeout(total=10)
            ) as r:
                return await r.json()
    except Exception as e:
        log.error(f'Summary API error: {e}')
        return None

# ── Command handlers ──────────────────────────────────────────────────────────

async def cmd_start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    text = (
        "*PhishBOT* checks links and messages for phishing.\n\n"
        "Send a link or paste the text, and the reply says how suspicious it is and why.\n\n"
        "/scan `<link or text>` checks one thing\n"
        "/stats shows what has been found so far\n"
        "/keywords lists the phrases it looks for\n"
        "/addkeyword adds a word (admins)\n"
        "/help shows this message"
    )
    if AUTO_SCAN:
        text += "\n\n_Messages in this chat are checked as they arrive, and their text is kept in the log of the server._"
    await update.message.reply_text(text, parse_mode='Markdown')

async def cmd_help(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await cmd_start(update, ctx)

async def cmd_scan(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not ctx.args:
        await update.message.reply_text(
            'Usage: `/scan <link or text>`', parse_mode='Markdown'
        )
        return
    input_text = ' '.join(ctx.args)
    await _do_scan(update, input_text, 'auto', 'telegram-command')

async def cmd_stats(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    summary = await api_summary()
    if not summary or not summary.get('success'):
        await update.message.reply_text('The statistics did not arrive. Is the API running?')
        return

    verdicts = { v['verdict']: v['count'] for v in summary.get('verdicts', []) }
    top_kw   = summary.get('topKeywords', [])

    lines = [
        '*Scans so far*\n',
        f"Phishing: `{verdicts.get('phishing', 0)}`",
        f"Suspicious: `{verdicts.get('suspicious', 0)}`",
        f"Clean: `{verdicts.get('clean', 0)}`\n",
        '*Phrases seen most*',
    ]
    for kw in top_kw[:5]:
        lines.append(f"`{kw['keyword']}`: {kw['hits']}, {kw['severity']}")

    await update.message.reply_text('\n'.join(lines), parse_mode='Markdown')

async def cmd_keywords(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    keywords = await api_list_keywords(25)
    if keywords is None:
        await update.message.reply_text('The list did not arrive. Is the API running?')
        return
    if not keywords:
        await update.message.reply_text('The list is empty.')
        return

    lines = ['*Phrases, the 25 seen most*\n']
    for kw in keywords:
        lines.append(f"`{kw['keyword']}`: {kw['severity']}, {kw['category']}, seen {kw['hits']} {'time' if kw['hits'] == 1 else 'times'}")

    await update.message.reply_text('\n'.join(lines), parse_mode='Markdown')

async def cmd_addkeyword(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    uid = update.effective_user.id
    if ADMIN_IDS and uid not in ADMIN_IDS:
        await update.message.reply_text('Only an admin can add a word.')
        return

    # Format: /addkeyword <keyword> [category] [severity]
    if not ctx.args:
        await update.message.reply_text(
            'Usage: `/addkeyword <keyword> [category] [low|medium|high|critical]`',
            parse_mode='Markdown'
        )
        return

    keyword  = ctx.args[0]
    category = ctx.args[1] if len(ctx.args) > 1 else 'general'
    severity = ctx.args[2] if len(ctx.args) > 2 else 'medium'

    result = await api_add_keyword(keyword, category, severity)
    if not result or not result.get('success'):
        await update.message.reply_text('The API did not answer, so nothing was added.')
        return

    results = result.get('results', [])
    if results and results[0].get('status') == 'added':
        await update.message.reply_text(
            f"Added `{keyword}`, {category}, {severity}.",
            parse_mode='Markdown'
        )
    else:
        await update.message.reply_text(f"`{keyword}` is already in the list.", parse_mode='Markdown')

# ── Auto-scan handler ─────────────────────────────────────────────────────────

URL_RE = re.compile(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', re.IGNORECASE)

async def auto_scan_handler(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not AUTO_SCAN or not update.message or not update.message.text:
        return

    text = update.message.text.strip()
    urls = URL_RE.findall(text)

    if urls:
        # Scan first URL found
        await _do_scan(update, urls[0], 'url', 'telegram-auto')
    elif len(text) > 30:
        # Scan longer messages as text
        await _do_scan(update, text, 'text', 'telegram-auto')

async def _do_scan(update: Update, input_text: str, input_type: str, source: str):
    msg = await update.message.reply_text('Checking…', parse_mode='Markdown')

    result = await api_scan(input_text, input_type, source)
    if not result or not result.get('success'):
        why = (result or {}).get('error') or 'The API does not answer.'
        await msg.edit_text(f'Nothing was checked. {why}')
        return

    verdict   = result.get('verdict', 'unknown')
    score     = result.get('score', 0)
    signals   = result.get('signals', [])
    matched   = result.get('matchedKw', [])
    scan_id   = result.get('id', '-')

    text_lines = [
        f"{verdict_badge(verdict, score)}\n",
        f"`{input_text[:80]}{'…' if len(input_text) > 80 else ''}`\n",
        signals_text(signals),
    ]

    if matched:
        text_lines.append(f'\nPhrases from the list: {", ".join(f"`{k}`" for k in matched[:5])}')

    text_lines.append(f'\n_Scan {scan_id[:8]}_')

    # Inline button for suspicious/phishing
    keyboard = None
    if verdict in ('suspicious', 'phishing'):
        keyboard = InlineKeyboardMarkup([[
            InlineKeyboardButton('Find it in the log', callback_data=f'report:{scan_id}'),
            InlineKeyboardButton('Mark as safe', callback_data=f'safe:{scan_id}'),
        ]])

    await msg.edit_text(
        '\n'.join(text_lines),
        parse_mode='Markdown',
        reply_markup=keyboard,
    )

async def callback_handler(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    query  = update.callback_query
    await query.answer()
    action, scan_id = query.data.split(':', 1)

    if action == 'report':
        await query.message.reply_text(
            f'Open the Log in the dashboard and look for scan `{scan_id}`',
            parse_mode='Markdown'
        )
    elif action == 'safe':
        await query.edit_message_reply_markup(None)
        await query.message.reply_text(
            'Marked as safe in this chat. The log on the server does not change.',
            parse_mode='Markdown'
        )

# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    if not TELEGRAM_TOKEN:
        log.error('TELEGRAM_TOKEN is not set. Copy .env.example to .env and fill it in.')
        return

    app = Application.builder().token(TELEGRAM_TOKEN).build()

    app.add_handler(CommandHandler('start',       cmd_start))
    app.add_handler(CommandHandler('help',        cmd_help))
    app.add_handler(CommandHandler('scan',        cmd_scan))
    app.add_handler(CommandHandler('stats',       cmd_stats))
    app.add_handler(CommandHandler('keywords',    cmd_keywords))
    app.add_handler(CommandHandler('addkeyword',  cmd_addkeyword))
    app.add_handler(CallbackQueryHandler(callback_handler))

    if AUTO_SCAN:
        app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, auto_scan_handler))

    log.info('PhishBOT is running…')
    app.run_polling(allowed_updates=Update.ALL_TYPES)

if __name__ == '__main__':
    main()
