from dataclasses import dataclass, field
from drafter import *

"""
PassGuard: An Interactive Password Strength Analyzer
Author: Rafael Gibrial
This application evaluates password strength based on length, character variety, and category-specific rules. 
It maintains an audit log of previous evaluations and provides actionable feedback to users.
"""

"""
Advanced Techniques Documentation:
1. Dataclass Factory Initialization: Utilizing `field(default_factory=list)` 
ensures mutable default objects (lists) are safely instantiated per session state.

2. Variadic Argument Unpacking: Using `*contents` in helper functions to 
accept an arbitrary number of positional component arguments dynamically.

3. Type-Hinted Complex Structures: Utilizing nested generic type hints 
(`tuple[int, str, list[tuple[str, bool]]]`) for strict type safety.

"""

# Setting up the Drafter framework for release with a custom website style, title, and metadata.
set_website_style("default")
set_website_title("PassGuard")
set_site_information(
    author = "Rafael Gibrial",
    description = "An interactive security tool to evaluate credential strength and maintain audit logs.",
    sources = "CICS106 Course Materials",
    planning = ["CS1 Final Project 0_ Pick a Problem.pdf", "CS1 Final Project 1_ Design.pdf","Final Project Mock Up.pdf"],
    links = "https://drafter-edu.github.io/drafter/reference/index.html"
)
set_website_favicon("")
set_page_transition("fade")
hide_debug_information()
set_website_framed(False)

@dataclass
class PasswordRecord:
    """
        A single record of a password evaluation, including the masked password, 
        score, rating label, and rule checks.
        
        Attributes:
            masked_password (str): The latest saved password in a partially obscured format.
            score (int): The latest saved password score.
            rating_label (str): The rating label for the latest password.
            checks (list[tuple[str, bool]]): A list of rule checks and their results.
    """
    masked_password: str
    score: int
    rating_label: str

    # Advanced type hinting for a list of tuples containing rule descriptions and boolean results
    # plus the use of `field(default_factory=list)` to ensure each instance has its own list
    checks: list[tuple[str, bool]] = field(default_factory=list)

@dataclass
class State:
    """
    The current state of the PassGuard application.
    
    Attributes:
        current_password (str): The latest password input by the user.
        history (list[PasswordRecord]): A list of previous password evaluations.
        is_strict (bool): Indicates whether strict mode is enabled.
        active_category (str): The currently selected password category.
    """
    current_password: str = ""
    history: list[PasswordRecord] = field(default_factory=list)
    is_strict: bool = False
    active_category: str = "Personal"

# ==========================================
# FUNCTIONS
# ==========================================

# Helper function to create a navigation bar with consistent layout and 
# design properties, allowing users to easily navigate between pages.
def nav_bar() -> PageContent:
    """
    Consistent navigation bar so users can easily find all pages, including Audit History.
    """
    return Row(
        Button("Home", index, style_padding="0.45rem 0.75rem", style_font_size="0.92rem"),
        Button("Password Analyzer", analyzer, style_padding="0.45rem 0.75rem", style_font_size="0.92rem"),
        Button("Audit History", history, style_padding="0.45rem 0.75rem", style_font_size="0.92rem"),
        Button("Security Tips", tips, style_padding="0.45rem 0.75rem", style_font_size="0.92rem"),
        Button("About", about, style_padding="0.45rem 0.75rem", style_font_size="0.92rem"),
        style_display="flex",
        style_flex_wrap="nowrap",
        style_justify_content="center",
        style_align_items="center",
        style_gap="0.4rem",
        style_padding_bottom="1rem",
        style_margin_bottom="1.25rem",
        style_border_bottom="1px solid #cbd5e1",
        style_width="100%"
    )

# Helper function to create a styled page container with consistent layout and 
# design properties utilizing variadic unpacking (*contents)
# *contents allows for any number of child components to be passed in, enabling flexible layout composition.
def styled_page_container(*contents) -> PageContent:
    """
    This function creates a styled container for page content, 
    applying consistent layout and design properties. It uses variadic unpacking 
    to accept any number of child components.
    
    Args:
        contents: Any number of child components to include in the container.
    Returns:
        PageContent: A styled Div container with the specified contents.
    """
    card = Div(
        nav_bar(),
        *contents,
        style_display="flex",
        style_flex_direction="column",
        style_align_items="center",
        style_max_width="820px",
        style_width="100%",
        style_margin="2rem auto",
        style_padding="2.25rem",
        style_background_color="#ffffff",
        style_color="#0f172a",
        style_font_family="'Segoe UI', system-ui, -apple-system, sans-serif",
        style_line_height="1.65",
        style_border="1px solid #cbd5e1",
        style_border_top="5px solid #2563eb",
        style_border_radius="16px",
        style_box_shadow="0 14px 35px rgba(15, 23, 42, 0.14)",
        style_text_align="center"
    )
    return Div(
        card,
        style_display="flex",
        style_flex_direction="column",
        style_justify_content="center",
        style_align_items="flex-start",
        style_width="100%",
        style_padding="1.5rem 0.75rem",
        style_border_radius="16px 16px",
        style_background="linear-gradient(135deg, #0f172a 0%, #1e293b 55%, #1d4ed8 100%)"
    )

# Helper function to return an emoji indicator next to the password rating based on score.
def rating_emoji(score: int) -> str:
    """
    Returns an emoji indicator based on the password score.

    Args:
        score (int): The password score.

    Returns:
        str: The emoji representing the password rating.
    """
    if score >= 80:
        return "🛡️"
    if score >= 60:
        return "⚡"
    if score >= 40:
        return "⚠️"
    return "🚨"

# Helper function to generate actionable tips for any failed checks so users know how to reach 100/100.
def improvement_tips(checks: list[tuple[str, bool]], score: int) -> list[str]:
    """
    This function generates actionable tips for any failed checks so users know how to reach 100/100.

    Args:
        checks (list[tuple[str, bool]]): A list of tuples containing the check name and its result.
        score (int): The current password score.

    Returns:
        list[str]: A list of improvement tips.
    """
    if not checks:
        return []
    if score == 100:
        return ["Max score reached! Keep this password unique and avoid reusing it."]

    tips = []
    for rule, passed in checks:
        if passed:
            continue
        if "8+ characters" in rule:
            tips.append("Make the password at least 8 characters long.")
        elif "12+ characters" in rule:
            tips.append("Expand to 12+ characters to earn the full length bonus.")
        elif "uppercase & lowercase" in rule:
            tips.append("Include both uppercase (A-Z) and lowercase (a-z) letters.")
        elif "numbers" in rule:
            tips.append("Add at least one number (0-9).")
        elif "Strict Mode: Contains symbols" in rule:
            tips.append("Add a special symbol (such as !, @, #, or $) to satisfy Strict Mode.")
        elif "Personal Standard" in rule:
            tips.append("For Personal mode, use 10+ characters and include a symbol to avoid the -10 penalty.")
        elif "Corporate Standard" in rule:
            tips.append("For Corporate mode, use 12+ characters and include a symbol to avoid the -15 penalty.")
        elif "Government Standard" in rule:
            tips.append("For Government mode, use at least 14 characters to avoid the -20 penalty.")
        else:
            tips.append(f"Address missing requirement: {rule}")

    if not tips:
        return ["All listed checks passed! Enable Strict Mode or check category rules to see if any extra modifiers apply."]

    return tips

# Decomposed helper functions for password evaluation logic
# Each evaluation aspect (length, variety, modifiers) is handled in its own function, 
# returning both score and checks for modularity and testability.

# This function evaluates the password length and returns a score and a list of checks.
def eval_length_rules(password: str) -> tuple[int, list[tuple[str, bool]]]:
    """
    This function evaluates the password length and returns a score and 
    a list of checks that evaluated to True for the password.
    
    Args:
        password (str): The password to evaluate.
    Returns:
        tuple[int, list[tuple[str, bool]]]: Score and list of checks for length rules.
    """
    score = 0
    checks = []

    if len(password) >= 8:
        checks.append(("Length: 8+ characters", True))
    else:
        checks.append(("Length: 8+ characters", False))

    if len(password) >= 12:
        checks.append(("Length: 12+ characters (+60 pts)", True))
    else:
        checks.append(("Length: 12+ characters (+60 pts)", False))

    if len(password) < 8:
        score += 10
    elif len(password) < 12:
        score += 40
    else:
        score += 60
        
    return score, checks

def eval_variety_rules(password: str) -> tuple[int, list[tuple[str, bool]]]:
    """
    This function evaluates the password variety and returns a score and 
    a list of checks that evaluated to True for the password.
    
    Args:
        password (str): The password to evaluate.
    Returns:
        tuple[int, list[tuple[str, bool]]]: Score and list of checks for variety rules.
    """
    score = 0
    checks = []

    has_upper = False
    for char in password:
        if char.isupper():
            has_upper = True
            break
    
    has_lower = False
    for char in password:
        if char.islower():
            has_lower = True
            break

    has_digit = False
    for char in password:
        if char.isdigit():
            has_digit = True
            break

    checks.append(("Contains uppercase & lowercase letters", has_upper and has_lower))
    if has_upper and has_lower:
        score += 15

    checks.append(("Contains numbers", has_digit))
    if has_digit:
        score += 15
        
    return score, checks

def eval_modifiers(password: str, is_strict: bool, category: str) -> tuple[int, list[tuple[str, bool]]]:
    """
    Helper function to apply strict mode and category-specific rules.
    
    Args:
        password (str): The password to evaluate.
        is_strict (bool): Indicates whether strict mode is enabled.
        category (str): The category of the password.
    Returns:
        tuple[int, list[tuple[str, bool]]]: Score modifier and list of checks for modifier rules.
    """
    score_modifier = 0
    checks = []

    has_symbol = False
    for char in password:

        # .isalnum() returns True if the character is alphanumeric (letters or digits),
        # so we check for non-alphanumeric characters to identify symbols.
        if not char.isalnum():
            has_symbol = True
            break

    if is_strict:
        checks.append(("Strict Mode: Contains symbols", has_symbol))
        if has_symbol:
            score_modifier += 10
        else:
            score_modifier -= 15

    if category == "Personal":
        personal_pass = len(password) >= 10 and has_symbol
        checks.append(("Personal Standard: 10+ characters & symbols", personal_pass))
        if not personal_pass:
            score_modifier -= 10

    if category == "Corporate":
        corp_pass = len(password) >= 12 and has_symbol
        checks.append(("Corporate Standard: 12+ characters & symbols", corp_pass))
        if not corp_pass:
            score_modifier -= 15

    if category == "Government":
        gov_pass = len(password) >= 14
        checks.append(("Government Standard: 14+ characters", gov_pass))
        if not gov_pass:
            score_modifier -= 20

    return score_modifier, checks

def eval_password(password: str, is_strict: bool, category: str) -> tuple[int, str, list[tuple[str, bool]]]:
    """
    This main evaluation function coordinates helper decomposition to 
    compute the final password score, rating label, and rule checks.
    
    Args:
        password (str): The password to evaluate.
        is_strict (bool): Indicates whether strict mode is enabled.
        category (str): The category of the password.
    Returns:
        tuple[int, str, list[tuple[str, bool]]]: Score, rating label, and checks.
    """
    if not password:
        return 0, "Empty", []

    # Decomposed modular function calls
    len_score, len_checks = eval_length_rules(password)
    var_score, var_checks = eval_variety_rules(password)
    mod_score, mod_checks = eval_modifiers(password, is_strict, category)

    # Aggregate scores and checks from all evaluation aspects
    total_score = max(0, min(100, len_score + var_score + mod_score))
    all_checks = len_checks + var_checks + mod_checks

    # Determine rating label based on total score using a clear threshold system
    if (total_score >= 80):
        label = "Very Strong"
    elif total_score >= 60:
        label = "Strong"
    elif total_score >= 40:
        label = "Fair"
    elif total_score >= 20:
        label = "Weak"
    else:
        label = "Very Weak"

    return total_score, label, all_checks

def mask_password(password: str) -> str:
    """
    This function returns a partially obscured version of the password.
    
    Args:
        password (str): The password to obscure.
    Returns:
        str: The masked password.
    """
    if len(password) <= 4:
        return "****"
    return password[:4] + "*" * (len(password) - 4)

# ==========================================
# ROUTES
# ==========================================

# Route 1: Button action route for submitting password analysis
# This route is triggered when the user submits a password for evaluation. 
# It uses state binding to maintain the current application state and records the evaluation in the history.
@route
def submit_analysis(state: State, current_password: str, is_strict: bool, active_category: str) -> Page:
    """Action triggered when evaluating the password using state binding."""
    score, label, checks = eval_password(current_password, is_strict, active_category)
    masked = mask_password(current_password)

    # Each password evaluation is recorded in the history with a PasswordRecord dataclass instance.
    record = PasswordRecord(masked_password = masked, score = score, rating_label = label, checks = checks)
    state.history.append(record)
    
    return results(state)

# Route 2: Home page where users can navigate to different sections of the application.
@route("/")
def index(state: State) -> Page:
    """Home page route displaying the welcome hub and navigation links."""
    home_content = styled_page_container(
        Header("Welcome to PassGuard", 1),
        Paragraph("An interactive security tool to evaluate credential strength, test complexity rules, and maintain audit logs."),
        Row(
            Button("Start Analyzing", analyzer),
            Button("Security Tips", tips),
            Button("About PassGuard", about)
        )
    )
    
    return Page(state, [home_content])

# Route 3: Analyzer page where users can input their password and select options for evaluation.
@route("/analyzer")
def analyzer(state: State) -> Page:
    """Analyzer page with grouped cards for password input, strict mode, and standard selection."""
    password_box = Div(
        Paragraph(
            "Enter a password to evaluate its strength based on length, character variety, and category rules.",
            style_margin="0 0 0.6rem 0",
            style_color="#334155",
            style_font_size="0.95rem"
        ),
        TextBox(
            "current_password",
            label="Enter Password",
            style_width="100%",
            style_padding="0.4rem 0.6rem",
            style_border="1px solid #cbd5e1",
            style_border_radius="6px"
        ),
        style_display="flex",
        style_flex_direction="column",
        style_align_items="center",
        style_text_align="center",
        style_width="100%",
        style_max_width="520px",
        style_padding="1rem",
        style_margin_bottom="1rem",
        style_background_color="#f8fafc",
        style_border="1px solid #cbd5e1",
        style_border_radius="10px"
    )

    strict_box = Div(
        Row(
            CheckBox(
                "is_strict",
                label="Enforce Strict Mode",
            ),
            Span(
                "Requires symbols and adjusts your score depending on whether symbols are present.",
                style_color="#475569",
                style_font_size="0.92rem",
                style_text_align="left"
            ),
            style_display="flex",
            style_flex_wrap="nowrap",
            style_align_items="center",
            style_justify_content="flex-start",
            style_gap="0.75rem",
            style_width="100%"
        ),
        style_width="100%",
        style_max_width="520px",
        style_padding="1rem 1.25rem",
        style_margin_bottom="1rem",
        style_background_color="#f8fafc",
        style_border="1px solid #cbd5e1",
        style_border_radius="10px"
    )

    standard_box = Div(
        Paragraph(
            "Choose a security standard to evaluate your password against category-specific rules:",
            style_margin="0 0 0.6rem 0",
            style_color="#334155"
        ),
        SelectBox("active_category", ["Personal", "Corporate", "Government"], label="Security Standard"),
        style_width="100%",
        style_max_width="520px",
        style_padding="1rem 1.25rem",
        style_margin_bottom="1.25rem",
        style_background_color="#f8fafc",
        style_border="1px solid #cbd5e1",
        style_border_radius="10px"
    )

    analyzer_content = styled_page_container(
        Header("Password Analyzer", 2),
        password_box,
        strict_box,
        standard_box,
        Button("Analyze Strength", submit_analysis)
    )

    return Page(state, [analyzer_content])

# Route 4: Results page where users can view the evaluation breakdown of their password, i
# ncluding score, rating label, and checks with visual indicators.
@route("/results")
def results(state: State) -> Page:
    """Results page displaying the evaluation breakdown with checkmarks/crosses and improvement tips."""
    if len(state.history) > 0:
        latest = state.history[-1]
    else:
        latest = PasswordRecord("****", 0, "No Analysis", [])
    # Preparing a display list of checks with visual indicators (checkmarks and crosses) for user-friendly feedback.
    check_display_list = []
    for rule, passed in latest.checks:
        if passed:
            check_display_list.append("✅ " + rule)
        else:
            check_display_list.append("❌ " + rule)

    badge = rating_emoji(latest.score)
    tips_list = improvement_tips(latest.checks, latest.score)

    results_content = styled_page_container(
        Header("Results", 2),
        Header(f"Score: {latest.score} / 100 ({latest.rating_label}) {badge}", 3),
        Paragraph(f"Evaluated Password: {latest.masked_password}"),
        Header("Condition Breakdown", 4),
        BulletedList(check_display_list) if check_display_list else Paragraph("No checks available."),
        Header("How to Improve Your Score", 4),
        BulletedList(tips_list) if tips_list else Paragraph("Run an analysis to see personalized improvement tips."),
        LineBreak(),
        Row(
            Button("Test Another", analyzer),
            Button("View Past Passwords", history),
            Button("Back to Home", index)
        )
    )

    return Page(state, [results_content])

# Route 5: History page where users can view a log of their previous password evaluations, 
# including masked passwords, scores, and rating labels.
@route("/history")
def history(state: State) -> Page:
    """History audit log page."""
    
    history_items = []
    for rec in state.history:
        masked = rec.masked_password
        score = rec.score
        label = rec.rating_label
        
        item = "Password: " + masked + " | Score: " + str(score) + " (" + label + ")"
        history_items.append(item)

    history_content = styled_page_container(
        Header("Audit History", 2),
        BulletedList(history_items) if history_items else Paragraph("No history recorded yet."),
        LineBreak(),
        Button("Return Home", index)
    )
    
    return Page(state, [history_content])

# Route 6: Tips page where users can access security guidelines and best practices for creating strong passwords.
@route("/tips")
def tips(state: State) -> Page:
    """Tips page providing structured security guidelines and best practices."""
    tips_list = [
        "🔑 Use long passphrases (4+ random words or 12+ characters) instead of short, predictable words.",
        "🚫 Never reuse passwords across different accounts—especially email, banking, and school/work logins.",
        "🔢 Mix uppercase letters, lowercase letters, numbers, and symbols to raise strength and avoid penalties.",
        "🛡️ Turn on multi-factor authentication (MFA) and use a password manager to store unique credentials safely."
    ]

    tips_card = Div(
        BulletedList(tips_list),
        style_text_align="left",
        style_max_width="560px",
        style_width="100%",
        style_padding="1rem 1.25rem",
        style_margin_bottom="1.25rem",
        style_background_color="#f8fafc",
        style_border="1px solid #cbd5e1",
        style_border_radius="10px"
    )

    tips_content = styled_page_container(
        Header("Security Tips", 2),
        Paragraph(
            "Practical habits to make your passwords harder to guess or crack:",
            style_color="#334155",
            style_margin_bottom="0.75rem"
        ),
        tips_card,
        Row(
            Button("Try the Analyzer", analyzer),
            Button("Back to Home", index)
        )
    )

    return Page(state, [tips_content])

# Route 7: About page where users can learn about the application architecture, purpose, and development details.
@route("/about")
def about(state: State) -> Page:
    """About page explaining the application architecture and purpose."""
    about_content = styled_page_container(
        Header("About PassGuard", 2),
        Paragraph("PassGuard evaluates password strength based on length, character variety, "
        "and category-specific rules. It maintains an audit log of previous evaluations and " \
        "provides actionable feedback to users."),
        LineBreak(),
        Button("Back to Home", index)
    )
    return Page(state, [about_content])

# ==========================================
# UNIT TESTS
# ==========================================

# Unit test for the nav_bar function
assert_equal(
    nav_bar(),
    Row(
        Button("Home", index, style_padding="0.45rem 0.75rem", style_font_size="0.92rem"),
        Button("Password Analyzer", analyzer, style_padding="0.45rem 0.75rem", style_font_size="0.92rem"),
        Button("Audit History", history, style_padding="0.45rem 0.75rem", style_font_size="0.92rem"),
        Button("Security Tips", tips, style_padding="0.45rem 0.75rem", style_font_size="0.92rem"),
        Button("About", about, style_padding="0.45rem 0.75rem", style_font_size="0.92rem"),
        style_display="flex",
        style_flex_wrap="nowrap",
        style_justify_content="center",
        style_align_items="center",
        style_gap="0.4rem",
        style_padding_bottom="1rem",
        style_margin_bottom="1.25rem",
        style_border_bottom="1px solid #cbd5e1",
        style_width="100%"
    )
)

# Unit test for the styled_page_container function
assert_equal(
    styled_page_container(Header("Test Header", 1), Paragraph("Test Paragraph")),
    Div(
        Div(
            nav_bar(),
            Header("Test Header", 1),
            Paragraph("Test Paragraph"),
            style_display="flex",
            style_flex_direction="column",
            style_align_items="center",
            style_max_width="820px",
            style_width="100%",
            style_margin="2rem auto",
            style_padding="2.25rem",
            style_background_color="#ffffff",
            style_color="#0f172a",
            style_font_family="'Segoe UI', system-ui, -apple-system, sans-serif",
            style_line_height="1.65",
            style_border="1px solid #cbd5e1",
            style_border_top="5px solid #2563eb",
            style_border_radius="16px",
            style_box_shadow="0 14px 35px rgba(15, 23, 42, 0.14)",
            style_text_align="center"
        ),
        style_display="flex",
        style_flex_direction="column",
        style_justify_content="center",
        style_align_items="flex-start",
        style_width="100%",
        style_padding="1.5rem 0.75rem",
        style_border_radius="16px 16px",
        style_background="linear-gradient(135deg, #0f172a 0%, #1e293b 55%, #1d4ed8 100%)"
    )
)

# Unit tests for rating_emoji
assert_equal(rating_emoji(90), "🛡️")
assert_equal(rating_emoji(65), "⚡")
assert_equal(rating_emoji(45), "⚠️")
assert_equal(rating_emoji(20), "🚨")

# Unit tests for improvement_tips
assert_equal(
    improvement_tips([("Length: 12+ characters (+60 pts)", False)], 50),
    ["Expand to 12+ characters to earn the full length bonus."]
)
assert_equal(
    improvement_tips([("Length: 8+ characters", True)], 100),
    ["Max score reached! Keep this password unique and avoid reusing it."]
)
assert_equal(improvement_tips([], 0), [])

# Unit tests for eval_length_rules
assert_equal(
    eval_length_rules("Abc1!"),
    (10, [("Length: 8+ characters", False), ("Length: 12+ characters (+60 pts)", False)])
)
assert_equal(
    eval_length_rules("Abc12345!"),
    (40, [("Length: 8+ characters", True), ("Length: 12+ characters (+60 pts)", False)])
)
assert_equal(
    eval_length_rules("SecretPass123!"),
    (60, [("Length: 8+ characters", True), ("Length: 12+ characters (+60 pts)", True)])
)

# Unit tests for eval_variety_rules
assert_equal(
    eval_variety_rules("secret1"),
    (15, [("Contains uppercase & lowercase letters", False), ("Contains numbers", True)])
)
assert_equal(
    eval_variety_rules("SecretPass!"),
    (15, [("Contains uppercase & lowercase letters", True), ("Contains numbers", False)])
)
assert_equal(
    eval_variety_rules("Secret123"),
    (30, [("Contains uppercase & lowercase letters", True), ("Contains numbers", True)])
)

# Unit tests for eval_modifiers
assert_equal(
    eval_modifiers("Short1", True, "Personal"),
    (-25, [
        ("Strict Mode: Contains symbols", False),
        ("Personal Standard: 10+ characters & symbols", False)
    ])
)
assert_equal(
    eval_modifiers("CorporatePass123!", True, "Corporate"),
    (10, [
        ("Strict Mode: Contains symbols", True),
        ("Corporate Standard: 12+ characters & symbols", True)
    ])
)
assert_equal(
    eval_modifiers("GovernmentPass123!", False, "Government"),
    (0, [("Government Standard: 14+ characters", True)])
)

# Unit test for the evaluate_password function with a sample password
assert_equal(
    eval_password("Secret123!", False, "Personal"),
    (
        70,
        "Strong",
        [
            ("Length: 8+ characters", True),
            ("Length: 12+ characters (+60 pts)", False),
            ("Contains uppercase & lowercase letters", True),
            ("Contains numbers", True),
            ("Personal Standard: 10+ characters & symbols", True)
        ]
    )
)

# Unit test for the mask_password function with a sample password
assert_equal(
    mask_password("Secret123!"),
    "Secr******"
)

# Unit test for the submit_analysis route with a sample password and state
assert_equal(
    submit_analysis(State(), "Secret123!", False, "Personal"),
    Page(
        State(
            current_password="",
            history=[PasswordRecord("Secr******", 70, "Strong", [
                ("Length: 8+ characters", True),
                ("Length: 12+ characters (+60 pts)", False),
                ("Contains uppercase & lowercase letters", True),
                ("Contains numbers", True),
                ("Personal Standard: 10+ characters & symbols", True)
            ])],
            is_strict=False,
            active_category="Personal"
        ),
        [
            styled_page_container(
                Header("Results", 2),
                Header("Score: 70 / 100 (Strong) ⚡", 3),
                Paragraph("Evaluated Password: Secr******"),
                Header("Condition Breakdown", 4),
                BulletedList([
                    "✅ Length: 8+ characters",
                    "❌ Length: 12+ characters (+60 pts)",
                    "✅ Contains uppercase & lowercase letters",
                    "✅ Contains numbers",
                    "✅ Personal Standard: 10+ characters & symbols"
                ]),
                Header("How to Improve Your Score", 4),
                BulletedList([
                    "Expand to 12+ characters to earn the full length bonus."
                ]),
                LineBreak(),
                Row(
                    Button("Test Another", analyzer),
                    Button("View Past Passwords", history),
                    Button("Back to Home", index),
                ),
            )
        ],
    ),
)

# Unit test for the index route to ensure correct page rendering and state management
assert_equal(
    index(State()),
    Page(
        State(
            current_password="",
            history=[],
            is_strict=False,
            active_category="Personal"
        ),
        [
            styled_page_container(
                Header("Welcome to PassGuard", 1),
                Paragraph(
                    "An interactive security tool to evaluate credential strength, "
                    "test complexity rules, and maintain audit logs."
                ),
                Row(
                    Button("Start Analyzing", analyzer),
                    Button("Security Tips", tips),
                    Button("About PassGuard", about),
                ),
            )
        ],
    ),
)

# Unit test for the analyzer route to ensure correct page rendering and state management
assert_equal(
    analyzer(State()),
    Page(
        State(
            current_password="",
            history=[],
            is_strict=False,
            active_category="Personal"
        ),
        [
            styled_page_container(
                Header("Password Analyzer", 2),
                Div(
                    Paragraph(
                        "Enter a password to evaluate its strength based on length, character variety, and category rules.",
                        style_margin="0 0 0.6rem 0",
                        style_color="#334155",
                        style_font_size="0.95rem"
                    ),
                    TextBox(
                        "current_password",
                        label="Enter Password",
                        style_width="100%",
                        style_padding="0.4rem 0.6rem",
                        style_border="1px solid #cbd5e1",
                        style_border_radius="6px"
                    ),
                    style_display="flex",
                    style_flex_direction="column",
                    style_align_items="center",
                    style_text_align="center",
                    style_width="100%",
                    style_max_width="520px",
                    style_padding="1rem",
                    style_margin_bottom="1rem",
                    style_background_color="#f8fafc",
                    style_border="1px solid #cbd5e1",
                    style_border_radius="10px"
                ),
                Div(
                    Row(
                        CheckBox(
                            "is_strict",
                            label="Enforce Strict Mode",
                        ),
                        Span(
                            "Requires symbols and adjusts your score depending on whether symbols are present.",
                            style_color="#475569",
                            style_font_size="0.92rem",
                            style_text_align="left"
                        ),
                        style_display="flex",
                        style_flex_wrap="nowrap",
                        style_align_items="center",
                        style_justify_content="flex-start",
                        style_gap="0.75rem",
                        style_width="100%"
                    ),
                    style_width="100%",
                    style_max_width="520px",
                    style_padding="1rem 1.25rem",
                    style_margin_bottom="1rem",
                    style_background_color="#f8fafc",
                    style_border="1px solid #cbd5e1",
                    style_border_radius="10px"
                ),
                Div(
                    Paragraph(
                        "Choose a security standard to evaluate your password against category-specific rules:",
                        style_margin="0 0 0.6rem 0",
                        style_color="#334155"
                    ),
                    SelectBox("active_category", ["Personal", "Corporate", "Government"], label="Security Standard"),
                    style_width="100%",
                    style_max_width="520px",
                    style_padding="1rem 1.25rem",
                    style_margin_bottom="1.25rem",
                    style_background_color="#f8fafc",
                    style_border="1px solid #cbd5e1",
                    style_border_radius="10px"
                ),
                Button("Analyze Strength", submit_analysis)
            )
        ]
    )
)

# Unit test for the results route to ensure correct page rendering and state management
assert_equal(
    results(State(history=[PasswordRecord("Secr******", 70, "Strong", [
        ("Length: 8+ characters", True),
        ("Length: 12+ characters (+60 pts)", False),
        ("Contains uppercase & lowercase letters", True),
        ("Contains numbers", True)
    ])])),
    Page(
        State(
            current_password="",
            history=[PasswordRecord("Secr******", 70, "Strong", [
                ("Length: 8+ characters", True),
                ("Length: 12+ characters (+60 pts)", False),
                ("Contains uppercase & lowercase letters", True),
                ("Contains numbers", True)
            ])],
            is_strict=False,
            active_category="Personal"
        ),
        [
            styled_page_container(
                Header("Results", 2),
                Header("Score: 70 / 100 (Strong) ⚡", 3),
                Paragraph("Evaluated Password: Secr******"),
                Header("Condition Breakdown", 4),
                BulletedList([
                    "✅ Length: 8+ characters",
                    "❌ Length: 12+ characters (+60 pts)",
                    "✅ Contains uppercase & lowercase letters",
                    "✅ Contains numbers"
                ]),
                Header("How to Improve Your Score", 4),
                BulletedList([
                    "Expand to 12+ characters to earn the full length bonus."
                ]),
                LineBreak(),
                Row(
                    Button("Test Another", analyzer),
                    Button("View Past Passwords", history),
                    Button("Back to Home", index)
                )
            )
        ]
    )
)

# Unit test for the history route to ensure correct page rendering and state management
assert_equal(
    history(State(history=[PasswordRecord("Secr******", 70, "Strong", [
        ("Length: 8+ characters", True),
        ("Length: 12+ characters (+60 pts)", False),
        ("Contains uppercase & lowercase letters", True),
        ("Contains numbers", True)
    ])])),
    Page(
        State(
            current_password="",
            history=[PasswordRecord("Secr******", 70, "Strong", [
                ("Length: 8+ characters", True),
                ("Length: 12+ characters (+60 pts)", False),
                ("Contains uppercase & lowercase letters", True),
                ("Contains numbers", True)
            ])],
            is_strict=False,
            active_category="Personal"
        ),
        [
            styled_page_container(
                Header("Audit History", 2),
                BulletedList([
                    "Password: Secr****** | Score: 70 (Strong)"
                ]),
                LineBreak(),
                Button("Return Home", index),
            )
        ],
    ),
)   

# Unit test for the tips route to ensure correct page rendering and state management
assert_equal(
    tips(State()),
    Page(
        State(
            current_password="",
            history=[],
            is_strict=False,
            active_category="Personal"
        ),
        [
            styled_page_container(
                Header("Security Tips", 2),
                Paragraph(
                    "Practical habits to make your passwords harder to guess or crack:",
                    style_color="#334155",
                    style_margin_bottom="0.75rem"
                ),
                Div(
                    BulletedList([
                        "🔑 Use long passphrases (4+ random words or 12+ characters) instead of short, predictable words.",
                        "🚫 Never reuse passwords across different accounts—especially email, banking, and school/work logins.",
                        "🔢 Mix uppercase letters, lowercase letters, numbers, and symbols to raise strength and avoid penalties.",
                        "🛡️ Turn on multi-factor authentication (MFA) and use a password manager to store unique credentials safely."
                    ]),
                    style_text_align="left",
                    style_max_width="560px",
                    style_width="100%",
                    style_padding="1rem 1.25rem",
                    style_margin_bottom="1.25rem",
                    style_background_color="#f8fafc",
                    style_border="1px solid #cbd5e1",
                    style_border_radius="10px"
                ),
                Row(
                    Button("Try the Analyzer", analyzer),
                    Button("Back to Home", index)
                )
            )
        ]
    )
)

# Unit test for the about route to ensure correct page rendering and state management
assert_equal(
    about(State()),
    Page(
        State(
            current_password="",
            history=[],
            is_strict=False,
            active_category="Personal"
        ),
        [
            styled_page_container(
                Header("About PassGuard", 2),
                Paragraph(
                    "PassGuard evaluates password strength based on length, character variety, and category-specific rules. " \
                    "It maintains an audit log of previous evaluations and provides actionable feedback to users."
                ),
                LineBreak(),
                Button("Back to Home", index),
            )
        ],
    ),
)   

# Start the server with initial state instance
start_server(State(), open_browser = False)