async function api(url, options = {}) {
    const response = await fetch(url, {
        credentials: "same-origin",
        ...options,
        headers: {
            ...(options.body ? { "Content-Type": "application/json" } : {}),
            ...(options.headers || {})
        }
    });

    if (response.status === 401 && url === "/api/profile") {
        window.location.replace("/login.html");
        throw new Error("Authentication required");
    }

    const text = await response.text();
    let data = {};

    try {
        data = text ? JSON.parse(text) : {};
    } catch {
        data = { message: text };
    }

    if (!response.ok) {
        const error = new Error(
            data.message || data.error || `Request failed (${response.status})`
        );
        error.status = response.status;
        throw error;
    }

    return data;
}

function showMessage(message, type = "error") {
    const element = document.getElementById("message");
    if (!element) return;

    element.textContent = message;
    element.className = `message ${type}`;
}

document.addEventListener("DOMContentLoaded", () => {
    const registerForm = document.getElementById("registerForm");
    const loginForm = document.getElementById("loginForm");
    const logoutButton = document.getElementById("logoutButton");

    if (registerForm) {
        registerForm.addEventListener("submit", async event => {
            event.preventDefault();

            const body = Object.fromEntries(
                new FormData(registerForm).entries()
            );

            try {
                await api("/api/auth/register", {
                    method: "POST",
                    body: JSON.stringify(body)
                });

                showMessage(
                    "Registration successful! Redirecting to login...",
                    "success"
                );

                registerForm.reset();
                setTimeout(() => location.href = "/login.html", 1200);

            } catch (error) {
                showMessage(error.message);
            }
        });
    }

    if (loginForm) {
        loginForm.addEventListener("submit", async event => {
            event.preventDefault();

            const body = Object.fromEntries(
                new FormData(loginForm).entries()
            );

            try {
                await api("/api/auth/login", {
                    method: "POST",
                    body: JSON.stringify(body)
                });

                showMessage("Login successful!", "success");
                setTimeout(() => location.href = "/profile.html", 700);

            } catch (error) {
                showMessage(error.message);
            }
        });
    }

    if (logoutButton) {
        logoutButton.addEventListener("click", async () => {
            try {
                await api("/api/auth/logout", { method: "POST" });
                location.href = "/login.html";
            } catch (error) {
                showMessage(error.message);
            }
        });

        loadProfile();
    }
});

async function loadProfile() {
    try {
        const data = await api("/api/profile");
        const user = data.user || data;

        document.getElementById("profileName").textContent =
            user.fullName || user.full_name || user.username || "WebShield User";

        document.getElementById("profileUsername").textContent =
            "@" + (user.username || "");

        document.getElementById("userId").textContent =
            user.userId ?? user.user_id ?? "-";

        document.getElementById("username").textContent =
            user.username || "-";

        document.getElementById("fullName").textContent =
            user.fullName || user.full_name || "-";

        document.getElementById("email").textContent =
            user.email || "-";

    } catch (error) {
        if (error.status !== 401) {
            showMessage(error.message);
        }
    }
}