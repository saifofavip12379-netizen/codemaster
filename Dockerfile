FROM node:22-slim
WORKDIR /app
COPY server.js platform.html index.html login.html setup.html ./
ENV DB_PATH=/data/codes.db
EXPOSE 3000
CMD ["node","server.js"]
