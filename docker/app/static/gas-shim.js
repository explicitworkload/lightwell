/* Calls the local Python app the same way the Apps Script pages called google.script.run. */
(function () {
  var names = [
    "apiCatalogSearch",
    "apiCatalogVersions",
    "apiCatalogRecent",
    "apiCatalogAdvisories",
    "apiAdvisoryLookup",
    "apiDependencyMatch",
    "apiAccessList",
    "apiAccessAdd",
    "apiAccessRemove"
  ];

  function runner() {
    var call = {
      _ok: function () {},
      _err: function () {}
    };
    call.withSuccessHandler = function (fn) {
      call._ok = fn;
      return call;
    };
    call.withFailureHandler = function (fn) {
      call._err = fn;
      return call;
    };
    names.forEach(function (name) {
      call[name] = function (payload) {
        fetch("/rpc/" + name, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload == null ? {} : payload)
        })
          .then(function (response) {
            return response.json();
          })
          .then(function (data) {
            call._ok(data);
          })
          .catch(function (err) {
            call._err(err);
          });
      };
    });
    return call;
  }

  window.google = window.google || {};
  window.google.script = window.google.script || {};
  window.google.script.run = {
    withSuccessHandler: function (fn) {
      return runner().withSuccessHandler(fn);
    },
    withFailureHandler: function (fn) {
      return runner().withFailureHandler(fn);
    }
  };
})();
