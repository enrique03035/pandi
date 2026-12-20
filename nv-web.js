// Versión web (iPhone, Android y navegadores): guarda la sesión en este dispositivo
(function () {
  const K = 'nido.sesion';
  window.nv = {
    web: true,
    saveSecret: async v => { try { localStorage.setItem(K, v); return true; } catch (e) { return false; } },
    loadSecret: async () => { try { return localStorage.getItem(K); } catch (e) { return null; } },
    clearSecret: async () => { try { localStorage.removeItem(K); } catch (e) {} }
  };
  document.addEventListener('DOMContentLoaded', () => {
    const r = document.getElementById('aRemember');
    if (r && r.parentNode) r.parentNode.lastChild.textContent = ' Recordarme en este dispositivo';
  });
})();
