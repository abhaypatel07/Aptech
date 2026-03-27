import { prisma } from "../config/prisma.js";
import {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
} from "../utils/jwt.js";
import { hashPassword, comparePassword } from "../utils/hash.js";
import { addDays } from "date-fns";

export class AuthService {
  async register(name: string, email: string, password: string) {
    const existingUser = await prisma.user.findUnique({
      where: { email },
    });

    if (existingUser) {
      throw new Error("User already exists");
    }

    const hashed = await hashPassword(password);

    const user = await prisma.user.create({
      data: {
        name,
        email,
        password_hash: hashed,
      },
    });

    return user;
  }

  async login(email: string, password: string) {
    const user = await prisma.user.findUnique({
      where: { email },
    });

    if (!user) throw new Error("Invalid credentials");

    const isValid = await comparePassword(password, user.password_hash);

    if (!isValid) throw new Error("Invalid credentials");

    const payload = { userId: user.id };

    const accessToken = generateAccessToken(payload);
    const refreshToken = generateRefreshToken(payload);

    // Store refresh token
    await prisma.refreshToken.create({
      data: {
        token: refreshToken,
        userId: user.id,
        expiresAt: addDays(new Date(), 7),
      },
    });

    return { accessToken, refreshToken };
  }

  async refreshToken(oldToken: string) {
    const stored = await prisma.refreshToken.findUnique({
      where: { token: oldToken },
    });

    if (!stored || stored.isRevoked) {
      throw new Error("Invalid refresh token");
    }

    if (stored.expiresAt < new Date()) {
      throw new Error("Refresh token expired");
    }

    const decoded: any = verifyRefreshToken(oldToken);

    const newAccessToken = generateAccessToken({
      userId: decoded.userId,
    });

    return { accessToken: newAccessToken };
  }

  async logout(token: string) {
    await prisma.refreshToken.updateMany({
      where: { token },
      data: { isRevoked: true },
    });
  }
}
