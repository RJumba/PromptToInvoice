import jwt from "jsonwebtoken";
import "dotenv/config";

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET?.trim() || ["dev-insecure-secret-change-me", "your_jwt_secret_here"].includes(JWT_SECRET.trim())) {
  throw new Error("Set JWT_SECRET to a private signing secret before starting the backend.");
}

// Verifies the "Authorization: Bearer <token>" header and attaches
// req.userId / req.userEmail for downstream handlers.
export function requireAuth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7).trim() : null;

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    const payload = jwt.verify(token, JWT_SECRET);
    req.userId = payload.sub;
    req.userEmail = payload.email;
    return next();
  } catch (err) {
    return res.status(401).json({
      success: false,
      message: "Invalid or expired session",
    });
  }
}

export { JWT_SECRET };
