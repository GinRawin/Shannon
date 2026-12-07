package app;

import app.db.Statement;

/** S12: the same-simple-name custom type must stay unclassified. */
public class SameName {
  void run(Statement statement, String input) {
    statement.executeQuery(input);
  }
}
