"""Optional Telegram channel. Start only with an operator-owned bot token."""
import os
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters
from risk.scanner import scan


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_message:
        await update.effective_message.reply_text("Paste a suspicious message after removing personal details. Telegram processes messages sent here.")


async def inspect(update: Update, context: ContextTypes.DEFAULT_TYPE):
    message = update.effective_message
    if not message or not message.text:
        return
    if len(message.text)>8000:
        await message.reply_text("Shorten the message and retry.")
        return
    result=scan(message.text)
    await message.reply_text("\n".join([result["verdict"],*result["flags"],*result["next_checks"]]))


if __name__=="__main__":
    app=Application.builder().token(os.environ["TELEGRAM_BOT_TOKEN"]).build()
    app.add_handler(CommandHandler("start",start))
    app.add_handler(MessageHandler(filters.ChatType.PRIVATE & filters.TEXT & ~filters.COMMAND,inspect))
    app.run_polling(allowed_updates=["message"])
