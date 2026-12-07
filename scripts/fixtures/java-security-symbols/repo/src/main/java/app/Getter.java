package app;

/** S10: a getter's declared return type carries a chain without any framework-specific mapping. */
public class Getter {
  private java.lang.ClassLoader loader;

  java.lang.ClassLoader getLoader() {
    return loader;
  }

  void use(String name) {
    getLoader().getResourceAsStream(name);
  }
}
