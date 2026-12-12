import os

from flask import Flask, jsonify, render_template, request

from config import Config, configure_logging
from database.models import db, init_database
from routes.api import api_bp
from routes.pages import pages_bp


def create_app(config_object=Config) -> Flask:
    """Create and configure the KeyGuard Flask application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
        instance_relative_config=True,
    )
    app.config.from_object(config_object)

    configure_logging(app)
    db.init_app(app)
    init_database(app)

    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)

    @app.errorhandler(404)
    def handle_404(error):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "Endpoint not found."}), 404
        return (
            render_template(
                "error.html",
                code=404,
                title="Page Not Found",
                message="The requested KeyGuard console route does not exist.",
                active_page="",
                unack_alerts_count=0,
                settings={},
                is_windows=True,
                platform_name="",
            ),
            404,
        )

    @app.errorhandler(500)
    def handle_500(error):
        app.logger.exception("Unhandled server error: %s", error)
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "Internal server error."}), 500
        return (
            render_template(
                "error.html",
                code=500,
                title="Internal Server Error",
                message="An unexpected error occurred while processing your request.",
                active_page="",
                unack_alerts_count=0,
                settings={},
                is_windows=True,
                platform_name="",
            ),
            500,
        )

    return app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("KEYGUARD_HOST", "127.0.0.1")
    port = int(os.environ.get("KEYGUARD_PORT", "5000"))
    print(f"KeyGuard Security Operations Center running at http://{host}:{port}")
    app.run(host=host, port=port, debug=False)
