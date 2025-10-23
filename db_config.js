const mysql = require('mysql2/promise');
require('dotenv').config();

const pool = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || 'Lion',
  database: process.env.DB_NAME || 'testing',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
});

pool.getConnection()
  .then(() => console.log('MySQL Database connected successfully'))
  .catch(err => console.error('Database connection failed:', err.message));

module.exports = pool;
