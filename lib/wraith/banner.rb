# frozen_string_literal: true

module Wraith
  module Banner
    NAME   = "WRAITH"
    AUTHOR = "d3xm0s"

    ART = <<~'ASCII'
       ██╗    ██╗██████╗  █████╗ ██╗████████╗██╗  ██╗
       ██║    ██║██╔══██╗██╔══██╗██║╚══██╔══╝██║  ██║
       ██║ █╗ ██║██████╔╝███████║██║   ██║   ███████║
       ██║███╗██║██╔══██╗██╔══██║██║   ██║   ██╔══██║
       ╚███╔███╔╝██║  ██║██║  ██║██║   ██║   ██║  ██║
        ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝   ╚═╝   ╚═╝  ╚═╝
    ASCII

    module_function

    def render
      [
        Colors.cyan(ART),
        "  " + Colors.bold(NAME) +
          Colors.gray("  ·  Web Recon & Attack-surface Inspection Toolkit  ") +
          Colors.bold("v#{VERSION}"),
        "  " + Colors.magenta("by #{AUTHOR}") +
          Colors.gray("  ·  point it at a domain and it maps the surface for you"),
        Colors.dim("  authorized testing only"),
        ""
      ].join("\n")
    end
  end
end
