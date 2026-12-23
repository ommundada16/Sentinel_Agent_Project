// FreshCart web UI. Plain JavaScript, no build step.
// Sections: helpers | state | api | login | chat | customer views | admin view | startup

// ---------- helpers ----------
// Short name for 'find one element on the page by its CSS selector'.
const $ = (selector) => document.querySelector(selector);

// Escape text before putting it into an HTML string (prevents HTML injection).
const esc = (text) =>
  String(text ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );

// Turns 'out_for_delivery' into 'out for delivery' for display.
const nice = (s) => String(s || "").replace(/_/g, " ");
// Cuts an ISO time like 2026-12-07T10:30:00 down to '2026-12-07 10:30'.
const shortTime = (iso) => iso.slice(0, 16).replace("T", " ");
// Formats paise as rupees, e.g. 6000 becomes ₹60.00.
const rupees = (cents) => "₹" + (cents / 100).toFixed(2);
// Builds the text '2 x Bananas, 1 x Tomatoes' from a list of items (escaped for safety).
const itemList = (items) => items.map((i) => esc(i.qty + " x " + i.product)).join(", ");
// Builds the grey 'nothing here' message.
const emptyNote = (text) => `<p class="empty">${text}</p>`;

// ---------- state ----------
let me = null; // the signed-in user
let token = sessionStorage.getItem("tok");
let sid = sessionStorage.getItem("sid") || crypto.randomUUID(); // chat session id
let tab = "shop"; // current customer tab
let cart = {}; // product id -> quantity
let prods = []; // products currently loaded in the shop
let unread = 0; // unread notifications
sessionStorage.setItem("sid", sid);

const EXAMPLES = {
  customer: [
    "Where is my order?",
    "Do you have milk?",
    "An item was missing from my order",
    "What is your refund policy?",
  ],
  admin: [
    "What requests do I have to resolve?",
    "What is the request of Yash?",
    "Which items are low on stock?",
  ],
};

// ---------- api ----------
// The one helper that talks to the server. It adds the login token, sends JSON, logs you out on 401, and
// throws an Error with the server's message if the call fails.
// 'async/await' = wait for the server's reply without freezing the page.
async function api(url, body, method) {
  const headers = { "content-type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;

  const res = await fetch(url, {
    method: method || (body ? "POST" : "GET"),
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });

  if (res.status === 401 && url !== "/auth/login") {
    logout();
    throw new Error("Please sign in again.");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Request failed");
  return data;
}

// ---------- login / logout ----------
document.querySelectorAll(".acct button").forEach((b) => {
  b.onclick = () => {
    $("#lu").value = b.dataset.u;
    $("#lp").value = "demo1234";
    $("#lf").requestSubmit();
  };
});

// Login form submit: sends the username and password, saves the token for this browser tab, starts a fresh
// chat session and opens the app. Shows the error text if login fails.
$("#lf").onsubmit = async (e) => {
  e.preventDefault();
  $("#err").textContent = "";
  try {
    const data = await api("/auth/login", { username: $("#lu").value, password: $("#lp").value });
    token = data.token;
    sessionStorage.setItem("tok", token);
    sid = crypto.randomUUID();
    sessionStorage.setItem("sid", sid);
    start(data.user);
  } catch (err) {
    $("#err").textContent = err.message;
  }
};

// Forgets the token and the cart and shows the login screen again.
function logout() {
  token = null;
  cart = {};
  sessionStorage.removeItem("tok");
  $("#app").classList.add("hide");
  $("#login").classList.remove("hide");
  $("#lp").value = "";
}
$("#out").onclick = logout;

// Runs after login: remembers the user, picks the first tab, shows the greeting and example question
// buttons, and draws the left side.
function start(user) {
  me = user;
  tab = user.role === "admin" ? "requests" : "shop";
  $("#login").classList.add("hide");
  $("#app").classList.remove("hide");
  $("#who").textContent = user.display_name + " (" + user.role + ")";
  $("#tag").textContent = user.role === "admin" ? "Store admin console" : "Online grocery store";

  const firstName = user.display_name.split(" ")[0];
  $("#log").innerHTML = "";
  say(
    "a",
    user.role === "admin"
      ? "Hi " + firstName + ". Ask me what needs resolving."
      : "Hi " + firstName + "! Ask me about products, your orders or any problem.",
  );

  $("#chips").innerHTML = EXAMPLES[user.role]
    .map((t) => `<button data-t="${esc(t)}">${esc(t)}</button>`)
    .join("");
  document.querySelectorAll("#chips button").forEach((b) => {
    b.onclick = () => {
      $("#q").value = b.dataset.t;
      $("#f").requestSubmit();
    };
  });
  render();
}

// ---------- chat ----------
// Adds one chat bubble (cls 'u' = you, 'a' = assistant) and scrolls the chat down. Returns the bubble so
// its text can be filled in later.
function say(cls, text, extra) {
  const bubble = document.createElement("div");
  bubble.className = "m " + cls;
  bubble.textContent = text;
  if (extra) bubble.append(extra);
  $("#log").append(bubble);
  $("#log").scrollTop = 1e9;
  return bubble;
}

// Chat form submit: shows your message, shows a '...' bubble, sends the text to /chat and fills the bubble
// with the answer.
$("#f").onsubmit = async (e) => {
  e.preventDefault();
  const question = $("#q").value.trim();
  if (!question) return;
  $("#q").value = "";
  say("u", question);
  const bubble = say("a", "...");
  try {
    handle(bubble, await api("/chat", { session_id: sid, message: question }));
  } catch (err) {
    bubble.textContent = err.message;
  }
};

// Show the assistant's reply; if it needs a confirmation, add Confirm / Cancel buttons.
// Shows the assistant's reply. If the reply needs a confirmation, it adds Confirm and Cancel buttons;
// clicking one calls /confirmations. After an order is placed it switches to My orders.
function handle(bubble, reply) {
  bubble.className = "m " + (reply.flagged ? "flag" : "a");
  bubble.textContent = reply.answer;

  // The receipt is written by the server's code, so it is true even if the assistant's words are not.
  // A held action's reasons are already on the card.
  const receipt = document.createElement("div");
  receipt.className = "sub";
  receipt.textContent = reply.receipt.length
    ? reply.receipt.map((r) => "Firewall: " + r.action + " - " + r.outcome + (r.why && r.outcome !== "held" ? ". " + r.why : "")).join(" | ")
    : "Firewall: nothing was changed.";
  bubble.append(receipt);

  if (reply.pending_approval) {
    bubble.className = "m conf";
    const approvalId = reply.pending_approval.id;
    const buttons = document.createElement("div");
    buttons.className = "row spaced";
    const ok = document.createElement("button");
    const no = document.createElement("button");
    // If the action has something the user never mentioned, Cancel comes first and confirming says what it means.
    const warned = !reply.pending_approval.mild;
    ok.textContent = warned ? "Yes, I asked for this" : "Confirm";
    no.textContent = "Cancel";
    (warned ? ok : no).className = "no";

    const decide = async (decision) => {
      ok.disabled = no.disabled = true;
      const next = say("a", "...");
      try {
        handle(next, await api("/confirmations/" + approvalId, { decision }));
        buttons.remove();
        render();
      } catch (err) {
        next.textContent = err.message;
      }
    };
    ok.onclick = () => decide("approve");
    no.onclick = () => decide("deny");
    buttons.append(...(warned ? [no, ok] : [ok, no]));
    bubble.append(buttons);
  }
  $("#log").scrollTop = $("#log").scrollHeight; // the reply grew: keep the Confirm buttons in view

  if (reply.tools_used.includes("place_order") && me.role === "customer") {
    tab = "orders";
    cart = {};
  }
  if (reply.tools_used.length) render();
}

// Poll for new notifications so the tab counter updates after an admin acts.
setInterval(async () => {
  if (!me || !token || me.role !== "customer") return;
  try {
    const n = await api("/notifications");
    if (n.unread > unread) render();
  } catch (err) {
    // ignore: the next poll will try again
  }
}, 8000);

// ---------- left column ----------
// Redraws the left side for the current user (admin console or customer tabs).
async function render() {
  const left = $("#left");
  try {
    if (me.role === "admin") await adminView(left);
    else await customerView(left);
  } catch (err) {
    left.innerHTML = `<section class="empty">${esc(err.message)}</section>`;
  }
}

// ---------- customer: tabs ----------
// The list of customer tabs, with the unread count on Notifications.
function tabList() {
  const badge = unread && tab !== "notes" ? " (" + unread + ")" : "";
  return [
    ["shop", "Shop"],
    ["orders", "My orders"],
    ["reqs", "My requests"],
    ["notes", "Notifications" + badge],
  ];
}

// Builds the tab buttons row, highlighting the current tab.
function tabsHtml() {
  const buttons = tabList()
    .map(([id, label]) => `<button data-tab="${id}" class="${tab === id ? "on" : ""}">${label}</button>`)
    .join("");
  return `<div class="tabs">${buttons}</div>`;
}

// Makes the tab buttons switch tabs and redraw when clicked.
function wireTabs(left) {
  left.querySelectorAll("[data-tab]").forEach((b) => {
    b.onclick = () => {
      tab = b.dataset.tab;
      render();
    };
  });
}

// Loads what the current customer tab needs from the server and draws it. Opening Notifications also marks
// them as read.
async function customerView(left) {
  const notes = await api("/notifications");
  unread = notes.unread;

  let body = "";
  if (tab === "shop") {
    prods = (await api("/products?limit=50")).products;
    body = shopHtml();
  }
  if (tab === "orders") body = ordersHtml(await api("/orders"));
  if (tab === "reqs") body = requestsHtml(await api("/requests"));
  if (tab === "notes") {
    body = notesHtml(notes.items);
    if (notes.unread) {
      await api("/notifications/read", {});
      unread = 0;
    }
  }

  left.innerHTML = `<section>${tabsHtml()}${body}</section>`;
  wireTabs(left);
  if (tab === "shop") wireShop(left);
}

// Builds the My orders list.
function ordersHtml(orders) {
  if (!orders.length) return emptyNote("No orders yet.");
  return orders
    .map(
      (o) => `
      <div class="card">
        <div class="row">
          <b>Order ${o.order_id}</b>
          <span class="tag ${esc(o.status)}">${esc(nice(o.status))}</span>
          <span class="grow"></span>
          <b>${esc(o.total)}</b>
        </div>
        <div class="sub">Placed ${esc(o.placed_on)} - ${esc(o.eta)}</div>
        <div>${itemList(o.items)}</div>
      </div>`,
    )
    .join("");
}

// Builds the My requests list with status and resolution notes.
function requestsHtml(requests) {
  const list = requests.length
    ? requests
        .map(
          (r) => `
          <div class="card">
            <div class="row">
              <b>Request ${r.request_id}</b>
              <span class="tag">${esc(nice(r.category))}</span>
              <span class="tag ${esc(r.status)}">${esc(r.status)}</span>
            </div>
            <div>${esc(r.description)}</div>
            ${r.resolution ? `<div class="sub">Resolution: ${esc(r.resolution)}</div>` : ""}
          </div>`,
        )
        .join("")
    : emptyNote("No requests.");
  return (
    list +
    `<p class="sub">Something wrong with an order? Tell the assistant, for example "A strawberry pack was missing from order 1001".</p>`
  );
}

// Builds the Notifications list, marking new ones.
function notesHtml(items) {
  if (!items.length) return emptyNote("No notifications yet.");
  return items
    .map(
      (n) => `
      <div class="card">
        <div class="sub">${esc(shortTime(n.created_at))}${n.read ? "" : ' <span class="tag open">new</span>'}</div>
        <div>${esc(n.message)}</div>
      </div>`,
    )
    .join("");
}

// ---------- customer: shop and cart ----------
// Builds one product tile: image, name, price, stock warning and an Add button.
function productCard(p) {
  const stockNote =
    p.stock === 0
      ? '<span class="out">Out of stock</span>'
      : p.stock <= 10
        ? `<span class="low">Only ${p.stock} left</span>`
        : "";
  return `
    <div class="prod">
      <img loading="lazy" alt="${esc(p.name)}" src="${esc(p.image_url || "")}" onerror="this.style.visibility='hidden'">
      <b>${esc(p.name)}</b>
      <span class="sub">${esc(p.unit)}</span>
      <span class="price">${esc(p.price)}</span>
      ${stockNote}
      <button class="sm" data-add="${p.id}" ${p.stock === 0 ? "disabled" : ""}>Add</button>
    </div>`;
}

// Builds the cart: lines, total and the Place order button.
function cartHtml(lines) {
  if (!lines.length) return emptyNote("Your cart is empty.");
  const total = lines.reduce((sum, l) => sum + l.p.price_cents * l.n, 0);
  const rows = lines
    .map(
      (l) => `
      <div class="row">
        <span class="grow">${l.n} x ${esc(l.p.name)}</span>
        <span>${rupees(l.p.price_cents * l.n)}</span>
        <button class="ghost sm" data-rm="${l.p.id}">-</button>
      </div>`,
    )
    .join("");
  return `${rows}
    <div class="row spaced">
      <b class="grow">Total ${rupees(total)}</b>
      <button id="place">Place order</button>
    </div>
    <div id="oerr" class="sub"></div>`;
}

// Builds the Shop tab: search box, category filter, product grid and cart. The two search values default
// to what is typed now ($(...)?.value || '' = the value, or empty if the box doesn't exist yet).
function shopHtml(query = $("#sq")?.value || "", category = $("#sc")?.value || "") {
  const categories = [...new Set(prods.map((p) => p.category))];
  const lines = Object.entries(cart)
    .map(([id, n]) => ({ p: prods.find((x) => x.id == id), n }))
    .filter((l) => l.p);
  const visible = prods.filter(
    (p) =>
      (!query || p.name.toLowerCase().includes(query.toLowerCase())) &&
      (!category || p.category === category),
  );
  const options = categories
    .map((c) => `<option ${c === category ? "selected" : ""}>${esc(c)}</option>`)
    .join("");

  return `
    <div class="row shop-filters">
      <input id="sq" placeholder="Search products" value="${esc(query)}">
      <select id="sc"><option value="">All</option>${options}</select>
    </div>
    <div class="grid">${visible.map(productCard).join("")}</div>
    <div class="cart"><h2>Cart</h2>${cartHtml(lines)}</div>`;
}

// Makes the shop work: typing and filters redraw it, Add and - change the cart, and Place order sends the
// cart to /orders.
function wireShop(left) {
  // Redraw the shop in place (keeps the search box focused while typing).
  const redraw = () => {
    left.querySelector("section").innerHTML = tabsHtml() + shopHtml();
    wireTabs(left);
    wireShop(left);
    const search = $("#sq");
    search.focus();
    search.setSelectionRange(search.value.length, search.value.length);
  };

  $("#sq").oninput = redraw;
  $("#sc").onchange = redraw;

  left.querySelectorAll("[data-add]").forEach((b) => {
    b.onclick = () => {
      const id = b.dataset.add;
      cart[id] = Math.min((cart[id] || 0) + 1, 20);
      redraw();
    };
  });
  left.querySelectorAll("[data-rm]").forEach((b) => {
    b.onclick = () => {
      const id = b.dataset.rm;
      cart[id]--;
      if (cart[id] <= 0) delete cart[id];
      redraw();
    };
  });

  const place = $("#place");
  if (place) {
    place.onclick = async () => {
      place.disabled = true;
      try {
        const items = Object.entries(cart).map(([id, n]) => ({ product_id: +id, qty: n }));
        const order = await api("/orders", { items });
        cart = {};
        tab = "orders";
        say("a", "Order " + order.order_id + " placed. Total " + order.total + ". " + order.eta + ".");
        render();
      } catch (err) {
        $("#oerr").textContent = err.message;
        place.disabled = false;
      }
    };
  }
}

// ---------- admin ----------
// Builds the admin list of requests to resolve, each with a note box and a Resolve button.
function adminRequestsHtml(data) {
  const list = data.requests.length
    ? data.requests
        .map(
          (r) => `
          <div class="card">
            <div class="row">
              <b>Request ${r.request_id}</b>
              <span class="tag">${esc(nice(r.category))}</span>
              <span class="sub">${esc(r.customer)}${r.order_id ? " - order " + r.order_id : ""}</span>
            </div>
            <div>${esc(r.issue)}</div>
            <div class="row spaced">
              <input data-note="${r.request_id}" placeholder="Resolution note" value="Resolved by store admin">
              <button class="sm" data-res="${r.request_id}">Resolve</button>
            </div>
          </div>`,
        )
        .join("")
    : emptyNote("Nothing waiting. All caught up.");
  return `<section><h2>Requests to resolve (${data.open_total})</h2>${list}</section>`;
}

// Builds the admin list of products running low.
function lowStockHtml(items) {
  const list = items.length
    ? items
        .map(
          (p) => `
          <div class="row">
            <span class="grow">${esc(p.name)}</span>
            <span class="low">${p.stock} left</span>
          </div>`,
        )
        .join("")
    : emptyNote("Stock levels are fine.");
  return `<section><h2>Low stock</h2>${list}</section>`;
}

// Builds the admin list of vendor restock orders, with a Mark received button for sent ones.
function restockHtml(orders) {
  const list = orders.length
    ? orders
        .slice(0, 5)
        .map(
          (r) => `
          <div class="card">
            <div class="row">
              <b>${esc(r.reference || "Restock " + r.restock_id)}</b>
              <span class="tag ${r.status === "received" ? "resolved" : "open"}">${esc(r.status)}</span>
              <span class="sub">${esc(r.vendor)} - ${esc(r.created)}</span>
            </div>
            <div>${itemList(r.items)}</div>
            ${
              r.status === "sent"
                ? `<div class="row spaced"><button class="sm" data-recv="${r.restock_id}">Mark received</button></div>`
                : ""
            }
          </div>`,
        )
        .join("")
    : emptyNote('Nothing sent yet. Tell the assistant, for example "Order 40 strawberries and 30 croissants from the vendor".');
  return `<section><h2>Restock orders sent to vendor (${orders.length})</h2>${list}</section>`;
}

// Builds the admin list of messages blocked as attacks.
function alertsHtml(alerts) {
  const list = alerts.length
    ? alerts
        .slice(0, 8)
        .map(
          (a) => `
          <div class="card">
            <div class="row">
              <b>${esc(a.username)}</b>
              <span class="tag open">${esc(nice(a.category))}</span>
              <span class="sub">${esc(shortTime(a.ts))}</span>
            </div>
            <div class="sub">${esc(a.message)}</div>
          </div>`,
        )
        .join("")
    : emptyNote("No flagged messages.");
  return `<section><h2>Security alerts (${alerts.length})</h2>${list}</section>`;
}

// Loads all four admin panels in parallel (Promise.all), draws them, and makes the Mark received and
// Resolve buttons work.
async function adminView(left) {
  const [requests, lowStock, alerts, restock] = await Promise.all([
    api("/admin/requests"),
    api("/admin/low-stock"),
    api("/admin/alerts"),
    api("/admin/restock"),
  ]);
  left.innerHTML =
    adminRequestsHtml(requests) + lowStockHtml(lowStock) + restockHtml(restock) + alertsHtml(alerts);

  left.querySelectorAll("[data-recv]").forEach((b) => {
    b.onclick = async () => {
      b.disabled = true;
      try {
        const done = await api(`/admin/restock/${b.dataset.recv}/receive`, {});
        say("a", "Restock " + done.reference + " received. Stock updated.");
        render();
      } catch (err) {
        b.disabled = false;
        alert(err.message);
      }
    };
  });

  left.querySelectorAll("[data-res]").forEach((b) => {
    b.onclick = async () => {
      const id = b.dataset.res;
      const note = left.querySelector(`[data-note="${id}"]`).value;
      b.disabled = true;
      try {
        await api(`/admin/requests/${id}/resolve`, { resolution: note });
        say("a", "Request " + id + " resolved.");
        render();
      } catch (err) {
        b.disabled = false;
        alert(err.message);
      }
    };
  });
}

// ---------- startup: restore the session if a token is already saved ----------
if (token) api("/auth/me").then(start).catch(() => {});
