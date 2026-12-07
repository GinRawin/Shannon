package app;

/** S18: a varargs call keeps its sink classification regardless of the argument count. */
public class Varargs {
  void build(String userInput) {
    String.format("%s and %s", userInput, "literal");
  }
}
