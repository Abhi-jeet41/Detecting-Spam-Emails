(function () {
  const form = document.getElementById("analysis-form");
  const input = document.getElementById("id_message");
  const count = document.getElementById("char-count");
  const clear = document.getElementById("clear-input");
  const button = document.getElementById("analyze-button");
  if (!form || !input || !count || !clear || !button) return;

  const updateCount = function () {
    count.textContent = input.value.length.toLocaleString() + " / 20,000 characters";
  };
  input.addEventListener("input", updateCount);
  clear.addEventListener("click", function () {
    input.value = "";
    updateCount();
    input.focus();
  });
  form.addEventListener("submit", function () {
    button.disabled = true;
    button.querySelector(".button-label").classList.add("d-none");
    button.querySelector(".button-loading").classList.remove("d-none");
  });
  updateCount();
}());
