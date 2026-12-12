import asyncio
import os

import discord

from pixguard import Level, Scanner

LOG_CHANNEL_ID = int(os.environ["LOG_CHANNEL_ID"])
MAX_BYTES = 25 * 1024 * 1024

intents = discord.Intents.default()
intents.message_content = True
client = discord.Client(intents=intents)
scanner = Scanner()
one_at_a_time = asyncio.Semaphore(1)


@client.event
async def on_message(message: discord.Message) -> None:
    if message.guild is None or message.author.bot:
        return
    report = scanner.scan_text(message.content)
    async with one_at_a_time:
        for attachment in message.attachments:
            if attachment.size > MAX_BYTES:
                report.unchecked.append(f"{attachment.filename}: too big")
                continue
            try:
                data = await attachment.read()
            except discord.HTTPException:
                report.unchecked.append(f"{attachment.filename}: download failed")
                continue
            report.merge(await asyncio.to_thread(scanner.scan_file, data, attachment.filename,
                                                 attachment.content_type))
    if not report.findings:
        return
    result = "reported only"
    if report.level == Level.DANGEROUS:
        try:
            await message.delete()
            result = "deleted"
        except discord.HTTPException:
            result = "COULD NOT BE DELETED"
    lines = [f"{f.reason} `{f.target}`" if f.target else f.reason for f in report.findings]
    channel = client.get_channel(LOG_CHANNEL_ID)
    if channel is not None:
        await channel.send(f"{message.author.mention} in {message.channel.mention}: {result}\n" + "\n".join(lines[:10]),
                           allowed_mentions=discord.AllowedMentions.none())


if __name__ == "__main__":
    client.run(os.environ["DISCORD_TOKEN"])
