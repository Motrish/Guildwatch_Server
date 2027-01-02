FROM python:3.15-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --create-home guildsync && mkdir /data && chown guildsync:guildsync /data
COPY app.py armory_ui.py battlenet.py armory_v2.py armory.py security.py portal.py recipes.py wow_assets.py guild_views.py characters.py discord_support.py discord_bot.py discord_visuals.py ./
COPY templates ./templates
COPY static ./static
ENV PYTHONDONTWRITEBYTECODE=1
USER guildsync
EXPOSE 8080
CMD ["gunicorn","--no-control-socket","--worker-tmp-dir","/tmp","--bind","0.0.0.0:8080","--workers","2","app:app"]
