(function () {
    var themeKey = "phishing-url-detection-theme";
    var root = document.documentElement;
    var themeButton = document.querySelector(".theme-toggle");
    var themeLabel = themeButton ? themeButton.querySelector("span") : null;
    var sidebar = document.getElementById("appSidebar");
    var menuButton = document.querySelector("[data-open-sidebar]");
    var closeButton = document.querySelector("[data-close-sidebar]");

    function setTheme(theme) {
        root.dataset.theme = theme;
        if (themeButton) {
            var nextTheme = theme === "dark" ? "light" : "dark";
            if (themeLabel) {
                themeLabel.textContent = nextTheme === "light" ? "Light appearance" : "Dark appearance";
            }
            themeButton.setAttribute("aria-label", "Switch to " + nextTheme + " appearance");
            themeButton.setAttribute("aria-pressed", String(theme === "light"));
        }
    }

    function closeSidebar() {
        document.body.classList.remove("sidebar-open");
        if (menuButton) {
            menuButton.setAttribute("aria-expanded", "false");
        }
    }

    var savedTheme = window.localStorage.getItem(themeKey);
    setTheme(savedTheme === "light" ? "light" : "dark");

    if (themeButton) {
        themeButton.addEventListener("click", function () {
            var nextTheme = root.dataset.theme === "dark" ? "light" : "dark";
            setTheme(nextTheme);
            window.localStorage.setItem(themeKey, nextTheme);
        });
    }

    if (menuButton && sidebar) {
        menuButton.setAttribute("aria-controls", "appSidebar");
        menuButton.setAttribute("aria-expanded", "false");
        menuButton.addEventListener("click", function () {
            var isOpen = document.body.classList.toggle("sidebar-open");
            menuButton.setAttribute("aria-expanded", String(isOpen));
        });
    }

    if (closeButton) {
        closeButton.addEventListener("click", closeSidebar);
    }

    document.querySelectorAll(".side-nav .nav-link").forEach(function (link) {
        link.addEventListener("click", closeSidebar);
    });

    document.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
            closeSidebar();
        }
    });

    document.querySelectorAll("[data-confirm]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            if (!window.confirm(form.dataset.confirm)) {
                event.preventDefault();
            }
        });
    });

    document.querySelectorAll("form[data-loading-label]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            if (event.defaultPrevented) {
                return;
            }
            var submitButton = form.querySelector('button[type="submit"]');
            if (!submitButton) {
                return;
            }
            submitButton.disabled = true;
            submitButton.classList.add("is-loading");
            submitButton.setAttribute("aria-label", form.dataset.loadingLabel);
            form.setAttribute("aria-busy", "true");
        });
    });

    var qrInput = document.getElementById("qr_image");
    var fileName = document.querySelector("[data-file-name]");
    if (qrInput && fileName) {
        qrInput.addEventListener("change", function () {
            fileName.textContent = qrInput.files.length
                ? qrInput.files[0].name
                : "No image selected";
        });
    }

    document.querySelectorAll("[data-copy-result]").forEach(function (button) {
        button.addEventListener("click", async function () {
            var result = document.querySelector(".result-status");
            var url = document.querySelector("[data-scan-url]");
            var feedback = document.querySelector("[data-copy-feedback]");
            var reasons = Array.from(document.querySelectorAll(".finding-reason"))
                .map(function (item) { return "- " + item.textContent.trim(); });
            var summary = [
                "Phishing URL Detection System",
                "Result: " + (result ? result.textContent.trim() : ""),
                "URL: " + (url ? url.textContent.trim() : ""),
                "Detected characteristics:",
            ].concat(reasons).join("\n");

            try {
                if (navigator.clipboard && window.isSecureContext) {
                    await navigator.clipboard.writeText(summary);
                } else {
                    var temporaryInput = document.createElement("textarea");
                    temporaryInput.value = summary;
                    temporaryInput.setAttribute("readonly", "");
                    temporaryInput.style.position = "fixed";
                    temporaryInput.style.opacity = "0";
                    document.body.appendChild(temporaryInput);
                    temporaryInput.select();
                    var copied = document.execCommand("copy");
                    temporaryInput.remove();
                    if (!copied) {
                        throw new Error("Copy command was not available.");
                    }
                }
                if (feedback) {
                    feedback.textContent = "Scan summary copied to clipboard.";
                }
            } catch (error) {
                if (feedback) {
                    feedback.textContent = "Copy was blocked by the browser. Select and copy the result manually.";
                }
            }
        });
    });

    document.querySelectorAll("form[data-clearable]").forEach(function (form) {
        form.addEventListener("reset", function () {
            window.setTimeout(function () {
                var name = form.querySelector("[data-file-name]");
                if (name) {
                    name.textContent = "No image selected";
                }
            }, 0);
        });
    });
})();
