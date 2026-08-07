/**
 * HYDRA NOTIFIER - BACKEND COMPLETO EM ARQUIVO ÚNICO COM MONGODB (V2)
 * =====================================================================
 * Stack: Express + Mongoose + JWT + Zod + bcrypt
 *
 * COMO USAR NO RAILWAY:
 * 1. Crie o projeto e adicione o plugin MongoDB (gera MONGO_URI / MONGODB_URI)
 * 2. Adicione as variáveis: JWT_SECRET, ADMIN_EMAIL
 *    (opcional) MERCADO_PAGO_ACCESS_TOKEN, APP_URL
 * 3. Suba este arquivo + package.json no seu Git e deploye:
 *      O Railway roda npm install + node server.js automaticamente
 *
 * ROTAS:
 * GET  /api/health                      - status do serviço
 * GET  /api/plans                       - planos ativos (público)
 * POST /api/auth/register               - cadastro
 * POST /api/auth/login                  - login
 * POST /api/auth/oauth                  - login social (google/github)
 * GET  /api/auth/me                     - perfil do usuário logado
 * POST /api/orders                      - cria pedido (pix)
 * GET  /api/orders                      - meus pedidos (admin vê todos)
 * POST /api/orders/:id/approve          - aprova pagamento (admin)
 * POST /api/orders/webhook/mercado-pago - webhook MP (opcional)
 * GET  /api/hours/balance               - saldo de horas
 * GET  /api/hours/history               - histórico
 * GET  /api/admin/users                 - usuários + saldo (admin)
 * PATCH /api/admin/users/:id/role       - altera papel (admin)
 * POST /api/admin/users/:id/hours       - adiciona/remove horas manual (admin)
 * GET  /api/admin/orders                - todos os pedidos (admin)
 * POST /api/admin/orders/:id/cancel     - cancela pedido (admin)
 * GET  /api/admin/plans                 - todos os planos (admin)
 * POST /api/admin/plans                 - cria plano (admin)
 * PATCH /api/admin/plans/:id            - edita plano (admin)
 */

import "dotenv/config";
import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import { z } from "zod";

const app = express();
const PORT = process.env.PORT || 3001;

const MONGO_URI =
  process.env.MONGO_URI ||
  process.env.MONGODB_URI ||
  process.env.MONGO_URL;
const JWT_SECRET = process.env.JWT_SECRET || "hydra-secret-change-me";
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").toLowerCase();
const MP_TOKEN = process.env.MERCADO_PAGO_ACCESS_TOKEN || "";

/* ===================================================================
 * MONGODB - CONEXÃO
 * =================================================================== */
if (MONGO_URI) {
  mongoose
    .connect(MONGO_URI)
    .then(() => console.log("🍃 MongoDB conectado"))
    .catch((e) => console.error("❌ Erro MongoDB:", e.message));
} else {
  console.error("❌ MONGO_URI nao configurado. Defina a variavel de ambiente (plugin MongoDB do Railway).");
  process.exit(1);
}

/* ===================================================================
 * MODELOS
 * =================================================================== */
const UserSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, maxlength: 120 },
    email: { type: String, required: true, unique: true, lowercase: true, maxlength: 200 },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ["user", "admin"], default: "user" },
    oauthProvider: { type: String, default: null },
    oauthId: { type: String, default: null },
  },
  { timestamps: true }
);
UserSchema.index({ oauthProvider: 1, oauthId: 1 }, { unique: true, sparse: true });
const User = mongoose.model("User", UserSchema);

const PlanSchema = new mongoose.Schema({
  name: { type: String, required: true, maxlength: 100 },
  hours: { type: Number, required: true, min: 1 },
  price: { type: Number, required: true, min: 0 },
  description: { type: String, maxlength: 500 },
  featured: { type: Boolean, default: false },
  active: { type: Boolean, default: true },
});
const Plan = mongoose.model("Plan", PlanSchema);

const OrderSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  planId: { type: mongoose.Schema.Types.ObjectId, ref: "Plan", required: true },
  hours: { type: Number, required: true },
  amount: { type: Number, required: true },
  status: { type: String, enum: ["pending", "paid", "cancelled"], default: "pending", index: true },
  paymentMethod: { type: String, default: "pix" },
  gatewayOrderId: { type: String, default: null },
  pixCode: { type: String, default: null },
  pixCopyPaste: { type: String, default: null },
  paidAt: { type: Date, default: null },
});
const Order = mongoose.model("Order", OrderSchema);

const HoursLogSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  orderId: { type: mongoose.Schema.Types.ObjectId, ref: "Order", default: null },
  amount: { type: Number, required: true },
  type: { type: String, enum: ["purchase", "manual_add", "manual_remove", "usage", "bonus"], required: true },
  description: { type: String, maxlength: 255 },
});
const HoursLog = mongoose.model("HoursLog", HoursLogSchema);

/* Seed dos planos iniciais */
async function seedPlans() {
  const defaults = [
    { name: "Pacote Inicial", hours: 10, price: 29.9, description: "Ideal para testar o Hydra Notifier.", featured: false },
    { name: "Pacote Popular", hours: 50, price: 119.9, description: "O pacote mais escolhido pelos usuarios.", featured: true },
    { name: "Pacote Pro", hours: 100, price: 199.9, description: "Para quem usa o notifier todos os dias.", featured: false },
  ];
  for (const d of defaults) {
    await Plan.updateOne({ name: d.name }, d, { upsert: true });
  }
}
seedPlans().catch((e) => console.error("Falha no seed dos planos:", e.message));

/* ===================================================================
 * AUTH - JWT
 * =================================================================== */
function signToken(user) {
  return jwt.sign({ id: user._id, email: user.email, role: user.role, name: user.name }, JWT_SECRET, {
    expiresIn: "7d",
  });
}

function verifyToken(token) {
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch {
    return null;
  }
}

async function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Nao autenticado. Envie o token no header Authorization." });
  const decoded = verifyToken(token);
  if (!decoded) return res.status(401).json({ error: "Token invalido ou expirado." });
  const user = await User.findById(decoded.id).select("name email role");
  if (!user) return res.status(401).json({ error: "Usuario nao existe mais." });
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Acesso restrito a administradores." });
  next();
}

/* ===================================================================
 * HELPERS DE HORAS
 * =================================================================== */
async function getUserHoursBalance(userId) {
  const agg = await HoursLog.aggregate([
    { $match: { userId } },
    { $group: { _id: null, total: { $sum: "$amount" } } },
  ]);
  return agg.length > 0 ? agg[0].total : 0;
}

async function addHours(userId, amount, type, meta = {}) {
  if (!Number.isInteger(amount)) throw new Error("amount deve ser inteiro");
  await HoursLog.create({
    userId,
    orderId: meta.orderId || null,
    amount,
    type,
    description: meta.description || null,
  });
  return getUserHoursBalance(userId);
}

/* ===================================================================
 * OAUTH - VALIDAÇÃO DO TOKEN COM O PROVEDOR
 * =================================================================== */
async function verifyOAuthToken(provider, accessToken) {
  if (provider === "google") {
    const res = await fetch("https://www.googleapis.com/oauth2/v3/userinfo", {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!res.ok) throw new Error("Token do Google invalido ou expirado.");
    const info = await res.json();
    return { email: info.email, name: info.name || info.email, sub: info.sub };
  }
  if (provider === "github") {
    const res = await fetch("https://api.github.com/user", {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/vnd.github+json" },
    });
    if (!res.ok) throw new Error("Token do GitHub invalido ou expirado.");
    const info = await res.json();
    let email = info.email;
    if (!email) {
      const emails = await fetch("https://api.github.com/user/emails", {
        headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/vnd.github+json" },
      }).then((r) => r.json());
      const primary = emails.find?.((e) => e.primary) || emails[0];
      email = primary?.email || null;
    }
    if (!email) throw new Error("Nao foi possivel obter o e-mail da conta GitHub.");
    return { email, name: info.name || info.login, sub: String(info.id) };
  }
  throw new Error("Provedor nao suportado.");
}

/* ===================================================================
 * ROTAS - AUTH
 * =================================================================== */
app.post("/api/auth/register", async (req, res) => {
  try {
    const data = z
      .object({
        name: z.string().min(2).max(120),
        email: z.string().email().max(200),
        password: z.string().min(8).max(200),
      })
      .parse(req.body);

    const existing = await User.findOne({ email: data.email.toLowerCase() });
    if (existing) return res.status(409).json({ error: "Este e-mail ja esta cadastrado." });

    const passwordHash = await bcrypt.hash(data.password, 10);
    const role = ADMIN_EMAIL && data.email.toLowerCase() === ADMIN_EMAIL ? "admin" : "user";
    const user = await User.create({
      name: data.name,
      email: data.email.toLowerCase(),
      passwordHash,
      role,
    });
    res.status(201).json({ token: signToken(user), user: sanitizeUser(user) });
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: "Dados invalidos.", details: err.issues });
    if (err.code === 11000) return res.status(409).json({ error: "Este e-mail ja esta cadastrado." });
    res.status(500).json({ error: "Erro interno ao cadastrar." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const data = z
      .object({
        email: z.string().email(),
        password: z.string().min(1).max(200),
      })
      .parse(req.body);

    const user = await User.findOne({
      email: data.email.toLowerCase(),
      oauthProvider: null,
    });

    if (!user || !(await bcrypt.compare(data.password, user.passwordHash))) {
      return res.status(401).json({ error: "E-mail ou senha incorretos." });
    }
    res.json({ token: signToken(user), user: sanitizeUser(user) });
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: "Dados invalidos.", details: err.issues });
    res.status(500).json({ error: "Erro interno ao fazer login." });
  }
});

app.post("/api/auth/oauth", async (req, res) => {
  try {
    const data = z
      .object({
        provider: z.enum(["google", "github"]),
        accessToken: z.string().min(10).max(2000),
        oauthId: z.string().min(1).max(255).optional(),
        name: z.string().min(2).max(120).optional(),
        email: z.string().email().max(200).optional(),
      })
      .parse(req.body);

    const verified = await verifyOAuthToken(data.provider, data.accessToken);
    const oauthId = verified.sub || data.oauthId;
    const name = verified.name || data.name || "Usuario";
    const email = verified.email || data.email;

    let user = await User.findOne({ oauthProvider: data.provider, oauthId });
    if (user) return res.json({ token: signToken(user), user: sanitizeUser(user) });

    const passwordHash = await bcrypt.hash(`${data.provider}-${oauthId}-${Date.now()}`, 10);
    const role = ADMIN_EMAIL && email.toLowerCase() === ADMIN_EMAIL ? "admin" : "user";
    user = await User.create({
      name,
      email: email.toLowerCase(),
      passwordHash,
      role,
      oauthProvider: data.provider,
      oauthId,
    });
    res.status(201).json({ token: signToken(user), user: sanitizeUser(user) });
  } catch (err) {
    if (err instanceof z.ZodError)
      return res.status(400).json({ error: "Dados OAuth invalidos.", details: err.issues });
    res.status(500).json({ error: "Erro interno ao processar OAuth." });
  }
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    if (!user) return res.status(404).json({ error: "Usuario nao encontrado." });
    res.json({ user: sanitizeUser(user) });
  } catch {
    res.status(500).json({ error: "Erro interno." });
  }
});

function sanitizeUser(u) {
  return { id: u._id, name: u.name, email: u.email, role: u.role, createdAt: u.createdAt };
}

/* ===================================================================
 * ROTAS - PLANOS
 * =================================================================== */
app.get("/api/plans", async (_req, res) => {
  try {
    const plans = await Plan.find({ active: true }).sort({ hours: 1 });
    res.json({ plans });
  } catch {
    res.status(500).json({ error: "Erro interno ao listar planos." });
  }
});

/* ===================================================================
 * ROTAS - PEDIDOS (ORDERS)
 * =================================================================== */
app.post("/api/orders", requireAuth, async (req, res) => {
  try {
    const data = z
      .object({
        planId: z.string().min(1),
        paymentMethod: z.enum(["pix"]).default("pix"),
      })
      .parse(req.body);

    const plan = await Plan.findOne({ _id: data.planId, active: true });
    if (!plan) return res.status(404).json({ error: "Plano indisponivel." });

    let gatewayOrderId = null,
      pixCode = null,
      pixCopyPaste = null;

    if (MP_TOKEN && data.paymentMethod === "pix") {
      try {
        const mp = await createMercadoPagoPix(plan, req.user);
        gatewayOrderId = mp.orderId;
        pixCode = mp.pixCode;
        pixCopyPaste = mp.copyPaste;
      } catch (mpErr) {
        console.error("[MercadoPago] Falha ao criar cobranca Pix, seguindo manual:", mpErr.message);
      }
    }

    const order = await Order.create({
      userId: req.user._id,
      planId: plan._id,
      hours: plan.hours,
      amount: plan.price,
      status: "pending",
      paymentMethod: data.paymentMethod,
      gatewayOrderId,
      pixCode,
      pixCopyPaste,
    });
    res.status(201).json({ order: formatOrder(order) });
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: "Dados invalidos.", details: err.issues });
    res.status(500).json({ error: "Erro interno ao criar pedido." });
  }
});

app.get("/api/orders", requireAuth, async (req, res) => {
  try {
    const filter = req.user.role === "admin" ? {} : { userId: req.user._id };
    const orders = await Order.find(filter).sort({ createdAt: -1 }).lean();
    res.json({ orders: orders.map(formatOrder) });
  } catch {
    res.status(500).json({ error: "Erro interno ao listar pedidos." });
  }
});

app.post("/api/orders/:id/approve", requireAuth, requireAdmin, async (req, res) => {
  try {
    const order = await Order.findById(req.params.id);
    if (!order) return res.status(404).json({ error: "Pedido nao encontrado." });

    const user = await User.findById(order.userId);
    if (!user) return res.status(404).json({ error: "Usuario do pedido nao encontrado." });
    if (order.status === "paid") return res.status(400).json({ error: "Pedido ja foi pago." });

    const now = new Date();
    order.status = "paid";
    order.paidAt = now;
    await order.save();
    const balance = await addHours(user._id, order.hours, "purchase", {
      orderId: order._id,
      description: `Compra do plano ${order._id} - ${order.hours}h`,
    });
    res.json({ order: formatOrder(order), balance });
  } catch {
    res.status(500).json({ error: "Erro interno ao aprovar pedido." });
  }
});

app.post("/api/orders/webhook/mercado-pago", async (req, res) => {
  try {
    const body = req.body || {};
    if (body.type !== "payment" && (!body.data || !body.data.id)) return res.json({ received: true });
    if (!MP_TOKEN) return res.json({ received: true });

    const paymentId = body.data?.id || body.id;
    const mpPayment = await fetch(`https://api.mercadopago.com/v1/payments/${paymentId}`, {
      headers: { Authorization: `Bearer ${MP_TOKEN}` },
    }).then((r) => r.json());

    if (mpPayment.status === "approved") {
      const order = await Order.findOne({ gatewayOrderId: String(paymentId) });
      if (order && order.status === "pending") {
        order.status = "paid";
        order.paidAt = new Date();
        await order.save();
        await addHours(order.userId, order.hours, "purchase", {
          orderId: order._id,
          description: "Pagamento confirmado via gateway",
        });
        console.log(`[Gateway] Pedido ${order._id} aprovado automaticamente para usuario ${order.userId}`);
      }
    }
    res.json({ received: true });
  } catch (err) {
    console.error("[Gateway] Erro no webhook:", err.message);
    res.json({ received: true, error: err.message });
  }
});

async function createMercadoPagoPix(plan, user) {
  const res = await fetch("https://api.mercadopago.com/v1/payments", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${MP_TOKEN}`,
    },
    body: JSON.stringify({
      transaction_amount: Number(plan.price),
      description: `Hydra Notifier - ${plan.name} (${plan.hours}h)`,
      payment_method_id: "pix",
      payer: { email: user.email, first_name: user.name.split(" ")[0] },
      notification_url: `${process.env.APP_URL || "https://localhost"}/api/orders/webhook/mercado-pago`,
    }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.message || "Falha ao criar cobranca Pix");
  const point = data.point_of_interaction?.transaction_data;
  return {
    orderId: String(data.id),
    pixCode: point?.qr_code_base64 || null,
    copyPaste: point?.qr_code || null,
  };
}

function formatOrder(o) {
  return {
    id: o._id,
    userId: o.userId,
    planId: o.planId,
    hours: o.hours,
    amount: Number(o.amount),
    status: o.status,
    paymentMethod: o.paymentMethod,
    pixCode: o.pixCode,
    pixCopyPaste: o.pixCopyPaste,
    paidAt: o.paidAt,
    createdAt: o.createdAt,
  };
}

/* ===================================================================
 * ROTAS - HORAS (USUÁRIO)
 * =================================================================== */
app.get("/api/hours/balance", requireAuth, async (req, res) => {
  try {
    res.json({ userId: req.user._id, balance: await getUserHoursBalance(req.user._id) });
  } catch {
    res.status(500).json({ error: "Erro interno ao consultar saldo." });
  }
});

app.get("/api/hours/history", requireAuth, async (req, res) => {
  try {
    const logs = await HoursLog.find({ userId: req.user._id })
      .sort({ createdAt: -1 })
      .limit(100)
      .populate({ path: "orderId", populate: { path: "planId", select: "name" } });
    res.json({
      history: logs.map((l) => ({
        id: l._id,
        amount: l.amount,
        type: l.type,
        description: l.description,
        planName: l.orderId?.planId?.name || null,
        createdAt: l.createdAt,
      })),
    });
  } catch {
    res.status(500).json({ error: "Erro interno ao consultar historico." });
  }
});

/* ===================================================================
 * ROTAS - ADMIN
 * =================================================================== */
app.get("/api/admin/users", requireAuth, requireAdmin, async (_req, res) => {
  try {
    const users = await User.find().sort({ createdAt: -1 });
    const withBalance = await Promise.all(
      users.map(async (u) => ({ ...sanitizeUser(u), balance: await getUserHoursBalance(u._id) }))
    );
    res.json({ users: withBalance });
  } catch {
    res.status(500).json({ error: "Erro interno ao listar usuarios." });
  }
});

app.patch("/api/admin/users/:id/role", requireAuth, requireAdmin, async (req, res) => {
  try {
    const data = z.object({ role: z.enum(["user", "admin"]) }).parse(req.body);
    const target = await User.findById(req.params.id);
    if (!target) return res.status(404).json({ error: "Usuario nao encontrado." });
    target.role = data.role;
    await target.save();
    res.json({ success: true });
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: "Dados invalidos." });
    res.status(500).json({ error: "Erro interno." });
  }
});

app.post("/api/admin/users/:id/hours", requireAuth, requireAdmin, async (req, res) => {
  try {
    const data = z
      .object({
        amount: z.number().int().min(1).max(9999),
        type: z.enum(["manual_add", "manual_remove"]).default("manual_add"),
        description: z.string().max(255).optional(),
      })
      .parse(req.body);

    const target = await User.findById(req.params.id);
    if (!target) return res.status(404).json({ error: "Usuario nao encontrado." });

    const amount = data.type === "manual_remove" ? -data.amount : data.amount;
    const balance = await addHours(target._id, amount, data.type, {
      description: data.description || "Ajuste manual pelo administrador",
    });
    res.json({ userId: target._id, balance });
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: "Dados invalidos." });
    res.status(500).json({ error: "Erro interno ao ajustar horas." });
  }
});

app.get("/api/admin/orders", requireAuth, requireAdmin, async (_req, res) => {
  try {
    const orders = await Order.find()
      .sort({ createdAt: -1 })
      .populate("userId", "name email")
      .populate("planId", "name")
      .lean();
    res.json({
      orders: orders.map((o) => ({
        id: o._id,
        userName: o.userId?.name || "Desconhecido",
        userEmail: o.userId?.email || "Desconhecido",
        planName: o.planId?.name || "Desconhecido",
        hours: o.hours,
        amount: Number(o.amount),
        status: o.status,
        paymentMethod: o.paymentMethod,
        paidAt: o.paidAt,
        createdAt: o.createdAt,
      })),
    });
  } catch {
    res.status(500).json({ error: "Erro interno ao listar pedidos." });
  }
});

app.post("/api/admin/orders/:id/cancel", requireAuth, requireAdmin, async (req, res) => {
  try {
    const order = await Order.findById(req.params.id);
    if (!order) return res.status(404).json({ error: "Pedido nao encontrado." });
    if (order.status === "paid") return res.status(400).json({ error: "Pedido pago nao pode ser cancelado." });
    order.status = "cancelled";
    await order.save();
    res.json({ success: true });
  } catch {
    res.status(500).json({ error: "Erro interno." });
  }
});

app.get("/api/admin/plans", requireAuth, requireAdmin, async (_req, res) => {
  try {
    const plans = await Plan.find().sort({ hours: 1 });
    res.json({ plans });
  } catch {
    res.status(500).json({ error: "Erro interno." });
  }
});

app.post("/api/admin/plans", requireAuth, requireAdmin, async (req, res) => {
  try {
    const data = z
      .object({
        name: z.string().min(1).max(100),
        hours: z.number().int().min(1),
        price: z.number().min(0),
        description: z.string().max(500).optional(),
        featured: z.boolean().optional(),
      })
      .parse(req.body);

    const plan = await Plan.create({
      name: data.name,
      hours: data.hours,
      price: data.price,
      description: data.description || null,
      featured: data.featured ? true : false,
    });
    res.status(201).json({ planId: plan._id });
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: "Dados invalidos." });
    res.status(500).json({ error: "Erro interno." });
  }
});

app.patch("/api/admin/plans/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const data = z
      .object({
        name: z.string().min(1).max(100).optional(),
        hours: z.number().int().min(1).optional(),
        price: z.number().min(0).optional(),
        description: z.string().max(500).optional(),
        featured: z.boolean().optional(),
        active: z.boolean().optional(),
      })
      .parse(req.body);

    await Plan.findByIdAndUpdate(req.params.id, data);
    res.json({ success: true });
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: "Dados invalidos." });
    res.status(500).json({ error: "Erro interno." });
  }
});

/* ===================================================================
 * HEALTH
 * =================================================================== */
app.get("/api/health", (_req, res) => {
  res.json({ status: "ok", service: "hydra-notifier" });
});

/* ===================================================================
 * START
 * =================================================================== */
app.use(cors());
app.use(express.json({ limit: "1mb" }));

app.listen(PORT, "0.0.0.0", () => {
  console.log(`🐍 Hydra Notifier API (MongoDB) rodando em http://0.0.0.0:${PORT}`);
});
