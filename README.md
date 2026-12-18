# Open Ouk Chaktrang (អុកចត្រង្គ — 3D Khmer Chess)

Interactive **3D Ouk Chaktrang (Khmer Chess)** web application powered by Three.js and a Cloudflare Workers + D1 backend.

> **New to Khmer Chess?** Read the full bilingual **[Rules, Piece Values, 8-Level Rank Ladder & Creator Guide (docs/TUTORIAL.md)](./docs/TUTORIAL.md)** — also available in-app via the **`?`** button!

## Features

- **Authentic 3D Ouk Chaktrang Board & Rules**
  - All traditional Khmer Chess pieces with carved Honey & Rosewood finishes:
    - **King** — ស្ដេច (*Sdach / Khun*)
    - **Rook** — ទូក (*Tuuk*, value `550`)
    - **Knight / Horse** — សេះ (*Seh*, value `380`)
    - **Bishop** — គោល (*Koul*, value `240`)
    - **Queen** — នាង (*Neang*, value `190`)
    - **Pawn** — ត្រី (*Trey*, value `100`) → flips to **Flipped Pawn** ត្រីបក់ (*Trey Bork*, value `190`) on rank 6 / rank 3
  - Special first-move leaps, Escape Counter, Rule Builder, and Coach Studio.
- **Khmer + English 3D Piece Labels (ON/OFF)**
  - Toggleable floating labels above every piece (`L` shortcut or toolbar **Labels / ឈ្មោះ** button).
- **Auto-Save & Resume (`localStorage`)**
  - Automatically saves board state, flipped pawns, turn, escape counter, and AI settings locally across refreshes.
- **BYOK Cloud AI + Worker Ouk Chaktrang Tactical Engine**
  - Supports OpenAI, Anthropic Claude, Google Gemini, DeepSeek, Kie.ai, and Rayu Gateway (`rayu_sk_...`).
  - Built-in Worker-side Ouk Chaktrang alpha-beta + quiescence + Static Exchange Evaluation (SEE) engine:
    - Enforces true Khmer Chess piece values (`ទូក > សេះ > គោល > នាង / ត្រីបក់ > ត្រី`)
    - Zero-tolerance bad-trade guard (prevents sacrificing `ទូក` or `សេះ` for defended `គោល / នាង / ត្រី`)
    - Detects forks (`+FORK_TRAP`), urgent escapes/defenses (`+ESCAPE` / `+PROTECT`), forced checkmates (`#MATE` / `#FORCED_MATE`), and endgame King cornering.

## Project Structure

```text
open-ouk-chaktrang/
├── src/
│   └── index.js            # Cloudflare Worker (API, AI proxy, Ouk Chaktrang tactical engine, HTMLRewriter)
├── public/
│   ├── assets/
│   │   └── ouk-chaktrang.glb  # 3D Ouk Chaktrang board & carved Honey/Rosewood piece models (glTF binary)
│   ├── index.html             # 3D Khmer Chess web client
│   └── admin.html             # Admin dashboard
├── schema.sql              # Cloudflare D1 database schema
├── wrangler.example.jsonc  # Example Wrangler configuration (copy to wrangler.jsonc)
├── .dev.vars.example       # Example local secrets (copy to .dev.vars)
└── package.json
```

## Quick Start (Cloudflare Workers)

1. **Install dependencies**
   ```bash
   npm install
   ```

2. **Configure Wrangler**
   ```bash
   cp wrangler.example.jsonc wrangler.jsonc
   cp .dev.vars.example .dev.vars
   ```
   Create a D1 database and put its `database_id` into `wrangler.jsonc`:
   ```bash
   npx wrangler d1 create open-ouk-chaktrang
   ```

3. **Initialize the D1 schema**
   ```bash
   npm run db:local
   # For production:
   npm run db:remote
   ```

4. **Run locally**
   ```bash
   npm run dev
   ```

5. **Set production secrets & deploy**
   ```bash
   npx wrangler secret put KC_GOOGLE_CLIENT_ID
   npx wrangler secret put KC_GOOGLE_CLIENT_SECRET
   npm run deploy
   ```

> **Security:** Never commit `wrangler.jsonc`, `.dev.vars`, `.env`, private keys, or database dumps — all are ignored in `.gitignore`.

## License

MIT © 2026 PHO ieng
