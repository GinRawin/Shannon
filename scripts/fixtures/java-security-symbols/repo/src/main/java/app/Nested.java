package app;

/** S16: nested types are reported with the canonical '$' form and still resolve. */
public class Nested {
  public static class Inner extends java.lang.ClassLoader {
  }

  void use(Inner inner, String name) {
    inner.getResourceAsStream(name);
  }
}
