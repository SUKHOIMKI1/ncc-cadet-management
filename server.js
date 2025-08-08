const express = require('express');
const cors = require('cors');
const mysql = require('mysql2');
const session = require('express-session');
const bcrypt = require('bcryptjs');

const app = express();
const port = 3000;

app.use(cors({
  origin: true,
  credentials: true
}));
app.use(express.json());
app.use(express.static(__dirname));
app.use(session({
  secret: 'your_secret_key',
  resave: false,
  saveUninitialized: true,
  cookie: { secure: false }
}));

// MySQL connection
const db = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: 'root', // adjust for your DB
  database: 'nccdb'
});
db.connect(err => {
  if (err) {
    console.error('❌ Database connection failed:', err);
    process.exit(1);
  }
  console.log('✅ Connected to MySQL database');
});

// === AUTH ROUTES ===

// User Registration
app.post('/register', async (req, res) => {
  const { name, email, password, role, college } = req.body;
  if (!name || !email || !password || !role) {
    return res.status(400).json({ error: 'All fields are required' });
  }
  db.query('SELECT id FROM users WHERE email = ?', [email], async (err, r) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    if (r.length > 0) return res.status(400).json({ error: 'Email already registered' });
    const password_hash = await bcrypt.hash(password, 10);
    db.query(
      'INSERT INTO users (name, email, password_hash, role, college) VALUES (?, ?, ?, ?, ?)',
      [name, email, password_hash, role, college || null],
      (err2) => {
        if (err2) return res.status(500).json({ error: 'Registration failed' });
        res.json({ message: 'User registered successfully' });
      }
    );
  });
});

// User Login
app.post('/login', (req, res) => {
  const { email, password } = req.body;
  db.query('SELECT * FROM users WHERE email = ?', [email], async (err, results) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    if (results.length === 0) return res.status(401).json({ error: 'Invalid credentials' });
    const user = results[0];
    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) return res.status(401).json({ error: 'Invalid credentials' });
    req.session.userId = user.id;
    req.session.role = user.role;
    req.session.name = user.name;
    req.session.college = user.college;
    res.json({ message: 'Login successful', role: user.role, name: user.name, college: user.college });
  });
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ message: 'Logged out' });
  });
});

app.get('/me', (req, res) => {
  if (req.session.userId) {
    res.json({
      id: req.session.userId,
      role: req.session.role,
      name: req.session.name,
      college: req.session.college
    });
  } else {
    res.status(401).json({ error: 'Not logged in' });
  }
});

// === CADETS (STUDENT INFO) ===
// Get: For student, only their record; for ANO, all cadets in same college
app.get('/cadets', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  if (req.session.role === 'student') {
    db.query('SELECT * FROM cadets WHERE user_id = ?', [req.session.userId], (err, results) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      res.json(results);
    });
  } else if (req.session.role === 'ano') {
    db.query(
      'SELECT c.* FROM cadets c JOIN users u ON c.user_id=u.id WHERE u.college = ?',
      [req.session.college],
      (err, results) => {
        if (err) return res.status(500).json({ error: 'Database error' });
        res.json(results);
      }
    );
  } else {
    res.status(403).json({ error: 'Unauthorized' });
  }
});

// Insert new cadet details (student: only once, ANO: for any user)
app.post('/cadets', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  if (req.session.role === 'student') {
    db.query('SELECT id FROM cadets WHERE user_id=?', [req.session.userId], (err, r) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      if (r.length > 0) return res.status(400).json({ error: "You already have a cadet record. Edit instead." });
      doCadetInsert(req, res, req.session.userId);
    });
  } else if (req.session.role === 'ano') {
    const user_id = parseInt(req.body.user_id) || req.session.userId; // ANO may specify user_id
    doCadetInsert(req, res, user_id);
  } else {
    res.status(403).json({ error: 'Unauthorized' });
  }
});

// This function matches EXACTLY the current cadets table (26 columns inc. nullable fields)
function doCadetInsert(req, res, user_id) {
  const cadet = req.body;
  const sql = `
    INSERT INTO cadets 
    (user_id, name, college, ano, email, phone, year_of_study, semester, address,
     father_name, mother_name, regimental_no, college_roll_no, certificate,
     total_camps, national_camps, normal_camps, hobbies,
     sports1, sports2, sports3, sports4, sports5)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `;
  const values = [
    user_id,
    cadet.name, cadet.college, cadet.ano, cadet.email, cadet.phone,
    cadet.year_of_study, cadet.semester, cadet.address, cadet.father_name, cadet.mother_name,
    cadet.regimental_no, cadet.college_roll_no, cadet.certificate,
    cadet.total_camps, cadet.national_camps, cadet.normal_camps, cadet.hobbies,
    cadet.sports1, cadet.sports2, cadet.sports3, cadet.sports4, cadet.sports5
  ];
  db.query(sql, values, (err, result) => {
    if (err) {
      console.error('Error adding cadet:', err);
      return res.status(500).json({ error: 'Database error (insert cadet)' });
    }
    res.json({ message: 'Cadet added successfully', id: result.insertId });
  });
}

// Edit (PUT): Only owner (student) or ANO (for their college)
app.put('/cadets/:id', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  const id = req.params.id;
  if (req.session.role === 'student') {
    db.query('SELECT * FROM cadets WHERE id=? AND user_id=?', [id, req.session.userId], (err, r) => {
      if (err || r.length === 0) return res.status(403).json({ error: 'Not allowed' });
      doCadetUpdate(req, res, id);
    });
  } else if (req.session.role === 'ano') {
    db.query(
      'SELECT c.* FROM cadets c JOIN users u ON c.user_id=u.id WHERE c.id=? AND u.college=?',
      [id, req.session.college],
      (err, r) => {
        if (err || r.length === 0) return res.status(403).json({ error: 'Not allowed' });
        doCadetUpdate(req, res, id);
      }
    );
  } else {
    res.status(403).json({ error: 'Unauthorized' });
  }
});
function doCadetUpdate(req, res, id) {
  const cadet = req.body;
  const sql = `
    UPDATE cadets SET
      name=?, college=?, ano=?, email=?, phone=?, year_of_study=?, semester=?, address=?,
      father_name=?, mother_name=?, regimental_no=?, college_roll_no=?, certificate=?,
      total_camps=?, national_camps=?, normal_camps=?, hobbies=?,
      sports1=?, sports2=?, sports3=?, sports4=?, sports5=?
    WHERE id=?
  `;
  const values = [
    cadet.name, cadet.college, cadet.ano, cadet.email, cadet.phone, cadet.year_of_study,
    cadet.semester, cadet.address, cadet.father_name, cadet.mother_name, cadet.regimental_no,
    cadet.college_roll_no, cadet.certificate, cadet.total_camps, cadet.national_camps, cadet.normal_camps,
    cadet.hobbies, cadet.sports1, cadet.sports2, cadet.sports3, cadet.sports4, cadet.sports5, id
  ];
  db.query(sql, values, (err) => {
    if (err) return res.status(500).json({ error: 'Database error (update cadet)' });
    res.json({ message: 'Cadet updated successfully' });
  });
}

// Delete: Only if authorized
app.delete('/cadets/:id', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  const id = req.params.id;
  if (req.session.role === 'student') {
    db.query('DELETE FROM cadets WHERE id=? AND user_id=?', [id, req.session.userId], (err, result) => {
      if (err) return res.status(500).json({ error: 'Database error (delete cadet)' });
      res.json({ message: 'Cadet deleted (student)' });
    });
  } else if (req.session.role === 'ano') {
    db.query(
      'DELETE c FROM cadets c JOIN users u ON c.user_id=u.id WHERE c.id=? AND u.college=?',
      [id, req.session.college],
      (err, result) => {
        if (err) return res.status(500).json({ error: 'Database error (delete cadet)' });
        res.json({ message: 'Cadet deleted (ano)' });
      }
    );
  } else {
    res.status(403).json({ error: 'Unauthorized' });
  }
});

// === ANO DETAILS ROUTES ===

// Get logged-in ANO's info
app.get('/ano/me', (req, res) => {
  if (!req.session.userId || req.session.role !== 'ano') return res.status(401).json({ error: 'Unauthorized' });
  db.query('SELECT * FROM ano_details WHERE user_id=?', [req.session.userId], (err, results) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    if (results.length === 0) {
      return res.json({ name: req.session.name });
    }
    res.json({ ...results[0], name: req.session.name });
  });
});

// Student can view their ANO's info
app.get('/ano/mine', (req, res) => {
  if (!req.session.userId || req.session.role !== 'student') return res.status(401).json({ error: 'Unauthorized' });
  db.query(
    'SELECT * FROM users WHERE role="ano" AND college = (SELECT college FROM users WHERE id=?)',
    [req.session.userId],
    (err, users) => {
      if (err || users.length === 0) return res.status(404).json({ error: 'ANO not found' });
      const anoUser = users[0];
      db.query('SELECT * FROM ano_details WHERE user_id=?', [anoUser.id], (err2, details) => {
        const info = {
          name: anoUser.name,
          rank: details[0]?.rank || '',
          achievements: details[0]?.achievements || ''
        };
        res.json(info);
      });
    });
});

// Add or update ANO details (for logged-in ano)
app.post('/ano/details', (req, res) => {
  if (!req.session.userId || req.session.role !== 'ano') return res.status(401).json({ error: 'Unauthorized' });
  const { rank, achievements } = req.body;
  db.query('SELECT * FROM ano_details WHERE user_id=?', [req.session.userId], (err, r) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    if (r.length === 0) {
      db.query('INSERT INTO ano_details (user_id, `rank`, achievements) VALUES (?, ?, ?)',
        [req.session.userId, rank, achievements],
        (err2) => {
          if (err2) return res.status(500).json({ error: 'Failed to save ANO details' });
          res.json({ message: 'ANO details added' });
        });
    } else {
      db.query('UPDATE ano_details SET `rank`=?, achievements=? WHERE user_id=?',
        [rank, achievements, req.session.userId],
        (err2) => {
          if (err2) return res.status(500).json({ error: 'Failed to update ANO details' });
          res.json({ message: 'ANO details updated' });
        });
    }
  });
});

app.listen(port, () => {
  console.log(`✅ Server running at http://localhost:${port}`);
});
