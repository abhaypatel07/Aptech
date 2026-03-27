import { Request, Response } from "express";
import { AuthService } from "../services/authService.js";

const authService = new AuthService();

export class AuthController {
  async register(req: Request, res: Response) {
    try {
      const { name, email, password } = req.body;

      const user = await authService.register(name, email, password);

      res.json({ user });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  }

  async login(req: Request, res: Response) {
    try {
      const { email, password } = req.body;

      const tokens = await authService.login(email, password);

      res.json(tokens);
    } catch (err: any) {
      res.status(401).json({ error: err.message });
    }
  }

  async refresh(req: Request, res: Response) {
    try {
      const { refreshToken } = req.body;

      const data = await authService.refreshToken(refreshToken);

      res.json(data);
    } catch (err: any) {
      res.status(401).json({ error: err.message });
    }
  }

  async logout(req: Request, res: Response) {
    try {
      const { refreshToken } = req.body;

      await authService.logout(refreshToken);

      res.json({ message: "Logged out successfully" });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  }
}
