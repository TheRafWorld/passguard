# 🛡️ PassGuard: An Interactive Password Strength Analyzer

An interactive web application built with Python and the **Drafter** framework that evaluates password strength based on length, character variety, Strict Mode enforcement, and category-specific security standards (**Personal**, **Corporate**, and **Government**). PassGuard also maintains a masked audit log of previous evaluations and provides actionable tips to help users reach a `100/100` score.

---

## 🌐 Live Deployment & Video Walkthroughs

* **Live Application:** [https://therafworld.github.io/passguard/](https://therafworld.github.io/passguard/)
* **Updated Demo Video (Post-Feedback):** [Watch Updated Walkthrough on Google Drive](https://drive.google.com/file/d/1orWa0g2iZSOFL25zBEbUgpUFEG-HfGEn/view?usp=drive_link)
* **Original Demo Video (Initial Version):** [Watch Original Walkthrough on Google Drive](https://drive.google.com/file/d/1yExKhBN9NYFQTEiWtalrxIj-9uuMZe6n/view?usp=sharing)

---

## ✨ Key Features

* **Multi-Factor Strength Scoring (`0–100`):** Evaluates length tiers (`<8`, `8–11`, `12+`), character variety (uppercase, lowercase, numbers), and special symbols.
* **Category-Specific Security Standards:**
  * **Personal:** Requires `10+` characters and symbols (`-10` penalty if unmet).
  * **Corporate:** Requires `12+` characters and symbols (`-15` penalty if unmet).
  * **Government:** Requires `14+` characters (`-20` penalty if unmet).
* **Strict Mode Toggle:** Enforces symbol requirements with a `+10` bonus when present or a `-15` penalty when missing.
* **Actionable Improvement Guidance:** Displays a condition-by-condition breakdown (`✅` / `❌`), rating badge (`🛡️`, `⚡`, `⚠️`, `🚨`), and personalized tips explaining how to improve any score below `100/100`.
* **Masked Audit History:** Logs evaluated passwords safely using partial masking (e.g., `Secr******`) alongside their scores and ratings.
* **Consistent Multi-Page Navigation:** Persistent single-row navigation bar across **Home**, **Password Analyzer**, **Audit History**, **Security Tips**, and **About**.

---

## 🗂️ Application Routes & Architecture

| Route | Purpose |
| :--- | :--- |
| `/` (`index`) | Welcome hub with quick navigation to the analyzer, tips, and project overview |
| `/analyzer` (`analyzer`) | Interactive form for password input, Strict Mode toggle, and security standard selection |
| `/results` (`results`) | Displays score out of 100, rating badge, rule breakdown, and improvement recommendations |
| `/history` (`history`) | Audit log displaying masked passwords, scores, and rating labels |
| `/tips` (`tips`) | Best practices and practical habits for creating strong, unique credentials |
| `/about` (`about`) | Overview of PassGuard's evaluation rules and architecture |

---

## 🛠️ Technical Highlights

* **Dataclass State Management:** Uses `@dataclass` models (`State` and `PasswordRecord`) with `field(default_factory=list)` for safe per-session history tracking.
* **Modular Evaluation Helpers:** Decomposes scoring logic into focused, testable functions (`eval_length_rules`, `eval_variety_rules`, `eval_modifiers`, `eval_password`, and `mask_password`).
* **Unit Tested:** Includes comprehensive `assert_equal` unit tests covering helper functions, scoring edge cases, and page routes.

---

## 🚀 Running Locally

1. Ensure Python and the `drafter` package are installed:
   ```bash
   pip install drafter
