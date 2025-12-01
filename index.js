const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();

// Security middleware
app.use(helmet());
app.use(cors({
  origin: ['http://localhost:3000', 'http://localhost:5173', 'https://*.onrender.com'],
  credentials: true
}));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100 // limit each IP to 100 requests per windowMs
});
app.use('/api/', limiter);

app.use(express.json());

// In-memory database (replace with MongoDB in production)
let users = [
  {
    id: 1,
    email: 'admin@globalinvestment360',
    password: '$2a$10$8K1p/a0dRTlR0eM8J5R5Ee5bW5c5Q5a5Z5e5bW5c5Q5a5Z5e5bW5c', // myhandwork
    role: 'admin',
    firstName: 'Global',
    lastName: 'Admin',
    balance: 10000.00,
    isActive: true,
    createdAt: new Date(),
    lastLogin: new Date()
  }
];

let trades = [];
let transactions = [];
let deposits = [];
let withdrawals = [];

// JWT Secret
const JWT_SECRET = process.env.JWT_SECRET || 'globaltrade360_secret_key_change_in_production';

// Auth Middleware
const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: 'No token provided' });
  }

  const token = authHeader.split(' ')[1];
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ success: false, message: 'Invalid or expired token' });
  }
};

const isAdmin = (req, res, next) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ success: false, message: 'Admin access required' });
  }
  next();
};

// Generate random ID
const generateId = () => Date.now() + Math.floor(Math.random() * 1000);

// Health check endpoint
app.get('/', (req, res) => {
  res.json({
    success: true,
    message: 'GlobalTrade360 API is running',
    version: '1.0.0',
    endpoints: {
      auth: ['POST /api/register', 'POST /api/login'],
      user: ['GET /api/user/profile', 'GET /api/user/trades'],
      admin: ['GET /api/admin/users', 'PUT /api/admin/users/:id/status', 'POST /api/admin/users/:id/balance'],
      trading: ['POST /api/trade/open', 'POST /api/trade/close/:id']
    }
  });
});

// Register endpoint
app.post('/api/register', async (req, res) => {
  try {
    const { email, password, firstName, lastName, phone } = req.body;

    // Validation
    if (!email || !password || !firstName || !lastName) {
      return res.status(400).json({ success: false, message: 'All fields are required' });
    }

    // Check if user exists
    const existingUser = users.find(user => user.email === email);
    if (existingUser) {
      return res.status(400).json({ success: false, message: 'User already exists' });
    }

    // Hash password
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    // Create user
    const newUser = {
      id: generateId(),
      email,
      password: hashedPassword,
      role: 'user',
      firstName,
      lastName,
      phone: phone || '',
      balance: 0.00,
      isActive: true,
      createdAt: new Date(),
      lastLogin: new Date()
    };

    users.push(newUser);

    // Generate token
    const token = jwt.sign(
      { 
        id: newUser.id, 
        email: newUser.email, 
        role: newUser.role 
      },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.status(201).json({
      success: true,
      message: 'Registration successful',
      token,
      user: {
        id: newUser.id,
        email: newUser.email,
        role: newUser.role,
        firstName: newUser.firstName,
        lastName: newUser.lastName,
        balance: newUser.balance,
        isActive: newUser.isActive
      }
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ success: false, message: 'Server error during registration' });
  }
});

// Login endpoint
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // Validation
    if (!email || !password) {
      return res.status(400).json({ success: false, message: 'Email and password are required' });
    }

    // Find user
    const user = users.find(u => u.email === email);
    if (!user) {
      return res.status(401).json({ success: false, message: 'Invalid credentials' });
    }

    // Check if account is active
    if (!user.isActive) {
      return res.status(403).json({ success: false, message: 'Account is disabled. Contact support.' });
    }

    // Verify password
    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ success: false, message: 'Invalid credentials' });
    }

    // Update last login
    user.lastLogin = new Date();

    // Generate token
    const token = jwt.sign(
      { 
        id: user.id, 
        email: user.email, 
        role: user.role 
      },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      success: true,
      message: 'Login successful',
      token,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        firstName: user.firstName,
        lastName: user.lastName,
        balance: user.balance,
        isActive: user.isActive
      }
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ success: false, message: 'Server error during login' });
  }
});

// Get user profile
app.get('/api/user/profile', authenticate, (req, res) => {
  try {
    const user = users.find(u => u.id === req.user.id);
    if (!user) {
      return res.status(404).json({ success: false, message: 'User not found' });
    }

    res.json({
      success: true,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        firstName: user.firstName,
        lastName: user.lastName,
        phone: user.phone,
        balance: user.balance,
        isActive: user.isActive,
        createdAt: user.createdAt,
        lastLogin: user.lastLogin
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Get user trades
app.get('/api/user/trades', authenticate, (req, res) => {
  try {
    const userTrades = trades.filter(trade => trade.userId === req.user.id);
    res.json({
      success: true,
      trades: userTrades,
      count: userTrades.length
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Open trade
app.post('/api/trade/open', authenticate, (req, res) => {
  try {
    const { symbol, type, amount, leverage } = req.body;
    const user = users.find(u => u.id === req.user.id);

    // Validation
    if (!symbol || !type || !amount) {
      return res.status(400).json({ success: false, message: 'Symbol, type, and amount are required' });
    }

    if (user.balance < parseFloat(amount)) {
      return res.status(400).json({ success: false, message: 'Insufficient balance' });
    }

    if (!user.isActive) {
      return res.status(403).json({ success: false, message: 'Account is disabled' });
    }

    // Create trade
    const trade = {
      id: generateId(),
      userId: user.id,
      symbol,
      type: type.toLowerCase(),
      amount: parseFloat(amount),
      leverage: parseInt(leverage) || 1,
      status: 'open',
      openPrice: (Math.random() * (100 - 1) + 1).toFixed(4), // Mock price
      openTime: new Date(),
      currentProfit: 0,
      stopLoss: req.body.stopLoss || null,
      takeProfit: req.body.takeProfit || null
    };

    // Deduct from balance
    user.balance -= trade.amount;

    // Record transaction
    const transaction = {
      id: generateId(),
      userId: user.id,
      type: 'trade_open',
      amount: -trade.amount,
      description: `Opened ${trade.type} trade for ${trade.symbol}`,
      timestamp: new Date(),
      tradeId: trade.id
    };

    trades.push(trade);
    transactions.push(transaction);

    res.json({
      success: true,
      message: 'Trade opened successfully',
      trade,
      newBalance: user.balance
    });

  } catch (error) {
    console.error('Trade open error:', error);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Close trade
app.post('/api/trade/close/:id', authenticate, (req, res) => {
  try {
    const tradeId = req.params.id;
    const trade = trades.find(t => t.id === parseInt(tradeId) && t.userId === req.user.id);

    if (!trade) {
      return res.status(404).json({ success: false, message: 'Trade not found' });
    }

    if (trade.status === 'closed') {
      return res.status(400).json({ success: false, message: 'Trade already closed' });
    }

    const user = users.find(u => u.id === req.user.id);
    
    // Calculate profit/loss (mock calculation)
    const profitLoss = (trade.amount * 0.05 * (Math.random() > 0.5 ? 1 : -1));
    
    // Update trade
    trade.status = 'closed';
    trade.closePrice = (parseFloat(trade.openPrice) * (1 + profitLoss / 100)).toFixed(4);
    trade.closeTime = new Date();
    trade.profitLoss = profitLoss;
    trade.currentProfit = profitLoss;

    // Update user balance
    user.balance += trade.amount + profitLoss;

    // Record transaction
    const transaction = {
      id: generateId(),
      userId: user.id,
      type: 'trade_close',
      amount: profitLoss,
      description: `Closed ${trade.type} trade for ${trade.symbol}. ${profitLoss >= 0 ? 'Profit' : 'Loss'}: $${Math.abs(profitLoss).toFixed(2)}`,
      timestamp: new Date(),
      tradeId: trade.id
    };

    transactions.push(transaction);

    res.json({
      success: true,
      message: `Trade closed. ${profitLoss >= 0 ? 'Profit' : 'Loss'}: $${Math.abs(profitLoss).toFixed(2)}`,
      trade,
      newBalance: user.balance
    });

  } catch (error) {
    console.error('Trade close error:', error);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ADMIN ENDPOINTS

// Get all users
app.get('/api/admin/users', authenticate, isAdmin, (req, res) => {
  try {
    const userList = users.map(user => ({
      id: user.id,
      email: user.email,
      firstName: user.firstName,
      lastName: user.lastName,
      phone: user.phone,
      role: user.role,
      balance: user.balance,
      isActive: user.isActive,
      createdAt: user.createdAt,
      lastLogin: user.lastLogin,
      totalTrades: trades.filter(t => t.userId === user.id).length,
      activeTrades: trades.filter(t => t.userId === user.id && t.status === 'open').length
    }));

    res.json({
      success: true,
      users: userList,
      total: userList.length
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Toggle user status
app.put('/api/admin/users/:id/status', authenticate, isAdmin, (req, res) => {
  try {
    const userId = parseInt(req.params.id);
    const { isActive } = req.body;

    const user = users.find(u => u.id === userId);
    if (!user) {
      return res.status(404).json({ success: false, message: 'User not found' });
    }

    user.isActive = isActive;

    res.json({
      success: true,
      message: `User account ${isActive ? 'enabled' : 'disabled'} successfully`,
      user: {
        id: user.id,
        email: user.email,
        isActive: user.isActive
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Update user balance
app.post('/api/admin/users/:id/balance', authenticate, isAdmin, (req, res) => {
  try {
    const userId = parseInt(req.params.id);
    const { amount, type, description } = req.body;

    if (!amount || !type) {
      return res.status(400).json({ success: false, message: 'Amount and type are required' });
    }

    const user = users.find(u => u.id === userId);
    if (!user) {
      return res.status(404).json({ success: false, message: 'User not found' });
    }

    const adjustmentAmount = parseFloat(amount);

    if (type === 'subtract' && user.balance < adjustmentAmount) {
      return res.status(400).json({ success: false, message: 'Insufficient balance' });
    }

    if (type === 'add') {
      user.balance += adjustmentAmount;
    } else if (type === 'subtract') {
      user.balance -= adjustmentAmount;
    }

    // Record transaction
    const transaction = {
      id: generateId(),
      userId: user.id,
      type: 'admin_adjustment',
      amount: type === 'add' ? adjustmentAmount : -adjustmentAmount,
      description: description || `Admin ${type} balance`,
      timestamp: new Date(),
      adminId: req.user.id
    };

    transactions.push(transaction);

    res.json({
      success: true,
      message: `Balance ${type}ed successfully`,
      newBalance: user.balance,
      transaction
    });
  } catch (error) {
    console.error('Balance update error:', error);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Get all trades (admin)
app.get('/api/admin/trades', authenticate, isAdmin, (req, res) => {
  try {
    res.json({
      success: true,
      trades: trades,
      total: trades.length,
      openTrades: trades.filter(t => t.status === 'open').length,
      closedTrades: trades.filter(t => t.status === 'closed').length
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Get all transactions (admin)
app.get('/api/admin/transactions', authenticate, isAdmin, (req, res) => {
  try {
    res.json({
      success: true,
      transactions: transactions,
      total: transactions.length
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Get system statistics
app.get('/api/admin/statistics', authenticate, isAdmin, (req, res) => {
  try {
    const totalUsers = users.length;
    const activeUsers = users.filter(u => u.isActive).length;
    const totalBalance = users.reduce((sum, user) => sum + user.balance, 0);
    const totalTrades = trades.length;
    const openTrades = trades.filter(t => t.status === 'open').length;
    const totalProfit = trades
      .filter(t => t.status === 'closed')
      .reduce((sum, trade) => sum + (trade.profitLoss || 0), 0);

    res.json({
      success: true,
      statistics: {
        totalUsers,
        activeUsers,
        inactiveUsers: totalUsers - activeUsers,
        totalBalance: parseFloat(totalBalance.toFixed(2)),
        totalTrades,
        openTrades,
        closedTrades: totalTrades - openTrades,
        totalProfit: parseFloat(totalProfit.toFixed(2)),
        totalTransactions: transactions.length
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Deposit endpoint
app.post('/api/deposit', authenticate, (req, res) => {
  try {
    const { amount, method } = req.body;
    const user = users.find(u => u.id === req.user.id);

    if (!amount || amount <= 0) {
      return res.status(400).json({ success: false, message: 'Invalid amount' });
    }

    const deposit = {
      id: generateId(),
      userId: user.id,
      amount: parseFloat(amount),
      method: method || 'bank_transfer',
      status: 'pending',
      timestamp: new Date()
    };

    deposits.push(deposit);

    res.json({
      success: true,
      message: 'Deposit request submitted. Admin approval required.',
      deposit
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Withdrawal endpoint
app.post('/api/withdraw', authenticate, (req, res) => {
  try {
    const { amount, method, walletAddress } = req.body;
    const user = users.find(u => u.id === req.user.id);

    if (!amount || amount <= 0) {
      return res.status(400).json({ success: false, message: 'Invalid amount' });
    }

    if (user.balance < parseFloat(amount)) {
      return res.status(400).json({ success: false, message: 'Insufficient balance' });
    }

    const withdrawal = {
      id: generateId(),
      userId: user.id,
      amount: parseFloat(amount),
      method: method || 'crypto',
      walletAddress: walletAddress || '',
      status: 'pending',
      timestamp: new Date()
    };

    withdrawals.push(withdrawal);

    res.json({
      success: true,
      message: 'Withdrawal request submitted. Admin approval required.',
      withdrawal
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// 404 handler
app.use('*', (req, res) => {
  res.status(404).json({
    success: false,
    message: 'Endpoint not found. Check / for available endpoints.'
  });
});

// Error handler
app.use((err, req, res, next) => {
  console.error('Server error:', err);
  res.status(500).json({
    success: false,
    message: 'Internal server error',
    error: process.env.NODE_ENV === 'development' ? err.message : undefined
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 GlobalTrade360 Backend running on port ${PORT}`);
  console.log(`📊 Admin Dashboard: http://localhost:${PORT}/`);
  console.log(`🔐 Admin Login: admin@globalinvestment360 / myhandwork`);
  console.log(`📈 Total Users: ${users.length}`);
  console.log(`💳 Total Balance: $${users.reduce((sum, user) => sum + user.balance, 0).toFixed(2)}`);
});