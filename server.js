const express = require("express");
const mysql = require("mysql2/promise");
const bcrypt = require("bcrypt");
const cors = require("cors");
const bodyParser = require("body-parser");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3000;

// 미들웨어 설정
app.use(cors());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

// MySQL 연결 풀 생성
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  port: process.env.DB_PORT,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
});

// 데이터베이스 연결 테스트
async function testConnection() {
  try {
    const connection = await pool.getConnection();
    console.log("✅ MySQL 데이터베이스 연결 성공");
    connection.release();
  } catch (error) {
    console.error("❌ MySQL 데이터베이스 연결 실패:", error.message);
  }
}

testConnection();

// ============================================
// API 엔드포인트
// ============================================

// 서버 상태 확인
app.get("/", (req, res) => {
  res.json({
    message: "MOLLU Backend API 서버가 실행 중입니다",
    status: "running",
    timestamp: new Date().toISOString(),
  });
});

// 회원가입 API
app.post("/api/register", async (req, res) => {
  const { email, password, username } = req.body;

  // 유효성 검사
  if (!email || !password || !username) {
    return res.status(400).json({
      success: false,
      message: "모든 필드를 입력해주세요",
    });
  }

  // 이메일 형식 검사
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) {
    return res.status(400).json({
      success: false,
      message: "올바른 이메일 형식이 아닙니다",
    });
  }

  // 비밀번호 길이 검사
  if (password.length < 6) {
    return res.status(400).json({
      success: false,
      message: "비밀번호는 최소 6자 이상이어야 합니다",
    });
  }

  try {
    // 이메일 중복 확인
    const [existingUsers] = await pool.query(
      "SELECT id FROM users WHERE email = ?",
      [email]
    );

    if (existingUsers.length > 0) {
      return res.status(409).json({
        success: false,
        message: "이미 사용 중인 이메일입니다",
      });
    }

    // 비밀번호 암호화
    const hashedPassword = await bcrypt.hash(password, 10);

    // 사용자 생성
    const [result] = await pool.query(
      "INSERT INTO users (email, password, username) VALUES (?, ?, ?)",
      [email, hashedPassword, username]
    );

    res.status(201).json({
      success: true,
      message: "회원가입이 완료되었습니다",
      userId: result.insertId,
    });
  } catch (error) {
    console.error("회원가입 에러:", error);
    res.status(500).json({
      success: false,
      message: "서버 오류가 발생했습니다",
    });
  }
});

// 로그인 API
app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;

  // 유효성 검사
  if (!email || !password) {
    return res.status(400).json({
      success: false,
      message: "이메일과 비밀번호를 입력해주세요",
    });
  }

  try {
    // 사용자 조회
    const [users] = await pool.query(
      "SELECT id, email, password, username, created_at FROM users WHERE email = ?",
      [email]
    );

    if (users.length === 0) {
      return res.status(401).json({
        success: false,
        message: "이메일 또는 비밀번호가 일치하지 않습니다",
      });
    }

    const user = users[0];

    // 비밀번호 확인
    const isPasswordValid = await bcrypt.compare(password, user.password);

    if (!isPasswordValid) {
      return res.status(401).json({
        success: false,
        message: "이메일 또는 비밀번호가 일치하지 않습니다",
      });
    }

    // 로그인 성공 - 비밀번호 제외하고 응답
    const { password: _, ...userWithoutPassword } = user;

    res.json({
      success: true,
      message: "로그인 성공",
      user: userWithoutPassword,
    });
  } catch (error) {
    console.error("로그인 에러:", error);
    res.status(500).json({
      success: false,
      message: "서버 오류가 발생했습니다",
    });
  }
});

// 이메일 중복 확인 API (선택사항)
app.get("/api/check-email/:email", async (req, res) => {
  const { email } = req.params;

  try {
    const [users] = await pool.query("SELECT id FROM users WHERE email = ?", [
      email,
    ]);

    res.json({
      available: users.length === 0,
      message:
        users.length === 0
          ? "사용 가능한 이메일입니다"
          : "이미 사용 중인 이메일입니다",
    });
  } catch (error) {
    console.error("이메일 확인 에러:", error);
    res.status(500).json({
      success: false,
      message: "서버 오류가 발생했습니다",
    });
  }
});

// 404 에러 처리
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "요청한 API를 찾을 수 없습니다",
  });
});

// 서버 시작
app.listen(PORT, () => {
  console.log(`\n🚀 서버가 포트 ${PORT}에서 실행 중입니다`);
  console.log(`📍 URL: http://localhost:${PORT}`);
  console.log(`📍 API 테스트: http://localhost:${PORT}/api/register\n`);
});
