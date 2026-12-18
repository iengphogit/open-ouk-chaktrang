# Open Ouk Chaktrang (អុកចត្រង្គ) — Official Rules, Skills & Features Guide

Welcome to **Open Ouk Chaktrang**, the interactive 3D + 2D Cambodian Chess (**អុកចត្រង្គ**) platform. This guide covers authentic Khmer Chess rules, piece values, player levels, controls, and creator tools in **English & ភាសាខ្មែរ**.

---

## 1. Khmer Chess Pieces & True Values (កូនអុក និងតម្លៃពិត)

> **Important:** Ouk Chaktrang is **NOT** Western Chess! The **Queen (`នាង`)** only moves 1 square diagonally (value `190`), while the **Knight (`សេះ`)** is a major attacking weapon (value `380`) second only to the **Rook (`ទូក`)**!

| Piece | Khmer Name | Value | Movement (Step) | Capture (Kill) | Special Skill |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **King** | **ស្ដេច** (*Sdach / Khun*) | Royal | 1 step in any of 8 directions | Same | **First-move Horse Leap:** On its very first move (if never checked or aligned on an enemy Rook's row/col), King may leap like a Knight `2 files left/right + 1 rank forward` onto an empty square. |
| **Rook** | **ទូក** (*Tuuk*) | **550** | Up to 7 squares orthogonally (`↑ ↓ ← →`) | Same | Strongest piece on the board. Aligning on the enemy King's row or column permanently cancels their King's first-move leap! |
| **Knight** | **សេះ** (*Seh*) | **380** | L-shape (`2×1` in 8 directions), jumps over pieces | Same | **2nd strongest piece!** Never trade a Knight for a defended Queen (`នាង`), Bishop (`គោល`), or Pawn (`ត្រី`). |
| **Bishop** | **គោល** (*Koul*) | **240** | 1 step diagonally (`↖ ↗ ↙ ↘`) **OR** 1 step straight forward (`↑`) | Same | 5 directions total (like a silver general in Shogi). |
| **Queen** | **នាង** (*Neang*) | **190** | 1 step diagonally (`↖ ↗ ↙ ↘`) | Same | **First-move 2-Forward Leap:** On its very first move, may leap 2 squares straight forward onto an empty square. |
| **Pawn** | **ត្រី** (*Trey*) | **100** | 1 step straight forward (`↑`) | 1 step diagonally forward (`↖ ↗`) | Starts on **Rank 3** (Honey) and **Rank 6** (Rosewood). Automatically **flips upside-down** on reaching Rank 6 (Honey) / Rank 3 (Rosewood). |
| **Flipped Pawn** | **ត្រីបក់** (*Trey Bork*) | **190** | 1 step diagonally (`↖ ↗ ↙ ↘`) | Same | Moves identically to a Queen (`នាង`). |

---

## 2. Special Ouk Chaktrang Rules (ច្បាប់ពិសេសនៃអុកចត្រង្គ)

### Board Setup
- **Honey** moves first (starts on Ranks 1 and 3, advancing toward Rank 8).
- **Rosewood** starts on Ranks 8 and 6, advancing toward Rank 1.
- Each player's **King (`ស្ដេច`)** starts to the right of their **Queen (`នាង`)** from their own perspective (opposite each other diagonally, not on the same file).

### Escape Counter — Board & Piece Honor (ការរាប់កំហិតអុក)
When one side is reduced to a **bare King** (or only King + weak pieces vs a stronger mating force), the **Escape Counter** starts. If the defending King survives the move limit without being checkmated, the match is a **Draw**:
- **2 Rooks** (`ទូក ២`): **8 moves**
- **1 Rook** (`ទូក ១`): **16 moves**
- **2 Bishops** (`គោល ២`): **22 moves**
- **2 Knights** (`សេះ ២`): **32 moves**
- **1 Bishop** (`គោល ១`): **44 moves**
- **1 Knight or 1 Queen** (`សេះ ១ ឬ នាង ១`): **64 moves**
- **Board Honor** (no pawns remaining on board): **64 moves**

---

## 3. 8-Level Player Rank Ladder & Adaptive AI (កម្រិតអ្នកលេង ៨ ថ្នាក់)

Enable **Adaptive AI (Match My Level)** inside **Settings (`⚙`) → Game & AI** so the AI automatically scales its strength to match your rank — easy and welcoming when you start, and progressively sharper as you win and level up:

| Level | Khmer Title | English Rank | AI Smartness | Mistake Rate | Wins to Unlock |
| :---: | :--- | :--- | :---: | :---: | :---: |
| **Lv 1** | **អ្នកចាប់ផ្ដើម** | Novice (*Trey*) | 20% | 38% | Start |
| **Lv 2** | **សិស្សអុក** | Apprentice (*Trey Bork*) | 32% | 28% | 2 wins |
| **Lv 3** | **អ្នកលេងភូមិ** | Village Player (*Neang*) | 45% | 20% | 5 wins |
| **Lv 4** | **អ្នកលេងក្លឹប** | Club Player (*Koul*) | 58% | 14% | 9 wins |
| **Lv 5** | **អ្នកប្រយុទ្ធសេះ** | Knight Tactician (*Seh*) | 70% | 9% | 14 wins |
| **Lv 6** | **មេទ័ពទូក** | Rook Commander (*Tuuk*) | 82% | 5% | 20 wins |
| **Lv 7** | **គ្រូអុក** | Khmer Master (*Kru Ouk*) | 92% | 2% | 28 wins |
| **Lv 8** | **មហាគ្រូអង្គរ** | Angkor Grandmaster (*Sdach*) | 100% | 0% | 38 wins |

---

## 4. Board Modes, Controls & Creator Tools

### View Mode Capsule Switch (`3D` | `3D+2D` | `2D`)
- **`3D` (Default):** Full interactive 3D board — tap/click pieces to move, drag to orbit, scroll/pinch to zoom.
- **`3D+2D` (Split View):** True split screen — **Horizontal (`Left / Right`)** by default on PC and **Vertical (`Top / Bottom`)** by default on Mobile, with a draggable divider bar and 1-click alignment/side swap buttons. Tapping or using keyboard controls on the 2D pad drives the live 3D board!
- **`2D`:** Full centered 2D board rendered directly from our carved 3D Ouk Chaktrang models.
- **Keyboard shortcuts:** `V` cycles view mode · `L` toggles Khmer/English piece labels · `Arrow` keys or `WASD` move the 2D square cursor · `Enter` / `Space` selects or moves a piece.

### Custom AI, AI vs AI Arena & Creator Studio
- **Custom AI Profiles (`Settings → Game & AI → ✨ Custom`):** Create unlimited named AI bots with custom Smartness, Aggression, Mistake Rate, **Custom Rules & Strategy Prompts** (up to 4,000 chars), Engine choice (Cloud LLM or Free Local Engine), and **Export / Import JSON**.
- **AI vs AI Arena (`🤖 AI vs AI` in bottom footer):** Pit any two named Custom AIs or Built-in AIs against each other with live **`▶ Start` / `⏹ Stop`** controls in the footer.
- **Customize Pieces (`Settings → 🎬 Creator Studio → ♟ Customize Pieces`):** Customize any piece's 3×3 Step & Kill matrix (`0–7` squares per direction), 5 special skills, trigger conditions, endgame limits, and save multiple named **Piece Rule Profiles** (`Export / Import JSON`).
- **Content Creator Studio (`Settings → 🎬 Creator Studio → 🎬 Open Content Creator Studio`):** Edit board setups, save **Lesson Profiles**, record videos, replay matches, and export/import a **Full Creator Pack (`.json`)** containing Board Setup + Piece Rules + Custom AIs in one file.
