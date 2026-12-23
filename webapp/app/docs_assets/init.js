// Starts Swagger UI; a file of its own, so that the page needs no inline scripts.
window.addEventListener("load", function () {
    window.ui = SwaggerUIBundle({
        url: "/openapi.json",
        dom_id: "#swagger-ui",
        deepLinking: true,
        layout: "BaseLayout",
        presets: [SwaggerUIBundle.presets.apis],
        // no requests to validator.swagger.io
        validatorUrl: null,
    });
});
