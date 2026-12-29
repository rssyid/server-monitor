'use strict';
try {
  var t = localStorage.getItem('sm_theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
} catch (e) { /* storage unavailable */ }
