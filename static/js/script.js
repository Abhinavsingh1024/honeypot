function showMessage() {
    alert("Welcome to our secure portal!");
}

function validateLogin(event) {
    event.preventDefault();
    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value.trim();
    const message = document.getElementById("login-message");

    const sanitizedUsername = username.replace(/[<>]/g, "");
    const sanitizedPassword = password.replace(/[<>]/g, "");

    if (sanitizedUsername === "admin" && sanitizedPassword === "password123") {
        message.textContent = "Login successful!";
        message.style.color = "green";
    } else {
        message.textContent = "Invalid username or password.";
        message.style.color = "red";
    }
    message.classList.remove("hidden");
}

function toggleForm(type) {
    const loginForm = document.getElementById("login-form");
    const registerForm = document.getElementById("register-form");
    const formTitle = document.getElementById("form-title");

    if (type === 'login') {
        loginForm.classList.remove("hidden");
        registerForm.classList.add("hidden");
        formTitle.textContent = "Login";
    } else {
        loginForm.classList.add("hidden");
        registerForm.classList.remove("hidden");
        formTitle.textContent = "Register";
    }
}

document.addEventListener("contextmenu", event => event.preventDefault());
document.addEventListener("keydown", event => {
    if (event.key === "F12" || (event.ctrlKey && event.shiftKey && event.key === "I")) {
        event.preventDefault();
    }
});
