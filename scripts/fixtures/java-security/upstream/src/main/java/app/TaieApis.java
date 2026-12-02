package app;

import java.net.DatagramPacket;
import java.net.HttpCookie;
import javax.servlet.http.HttpServletRequestWrapper;

/**
 * Minimal calls into APIs that the production rule set imports from the pinned Tai-e taint config.
 * These are external-input sources; a fixed argument must not be constant-filtered.
 */
public class TaieApis {
  void sources(HttpCookie cookie, DatagramPacket packet, HttpServletRequestWrapper wrapper) {
    cookie.getComment();
    packet.getSocketAddress();
    wrapper.getParameterValues("a");
  }
}
