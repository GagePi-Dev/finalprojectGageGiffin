// Attack Surface Monitor: the only JavaScript the pages need.

// Light and dark mode: remember the choice in this browser
document.querySelectorAll("[data-theme-toggle]").forEach(function (button) {
  function show() {
    var dark = document.documentElement.getAttribute("data-bs-theme") === "dark";
    button.textContent = dark ? "Light mode" : "Dark mode";
  }
  show();
  button.addEventListener("click", function () {
    var dark = document.documentElement.getAttribute("data-bs-theme") === "dark";
    var mode = dark ? "light" : "dark";
    document.documentElement.setAttribute("data-bs-theme", mode);
    try { localStorage.setItem("theme", mode); } catch (error) { /* private browsing */ }
    show();
  });
});

// Copy buttons: <button data-copy="text to copy">Copy</button>
document.querySelectorAll("[data-copy]").forEach(function (button) {
  button.addEventListener("click", function () {
    navigator.clipboard.writeText(button.dataset.copy).then(function () {
      var label = button.textContent;
      button.textContent = "Copied";
      setTimeout(function () { button.textContent = label; }, 1500);
    });
  });
});
