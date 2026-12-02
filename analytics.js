// Google Analytics for ozzbird.com — every page loads this file.
// To change the ID or switch tracking off, edit only this file.
(function () {
  var id = 'G-PZYPXYXF7S';
  var s = document.createElement('script');
  s.async = true;
  s.src = 'https://www.googletagmanager.com/gtag/js?id=' + id;
  document.head.appendChild(s);
  window.dataLayer = window.dataLayer || [];
  window.gtag = function () { dataLayer.push(arguments); };
  gtag('js', new Date());
  gtag('config', id);
})();
