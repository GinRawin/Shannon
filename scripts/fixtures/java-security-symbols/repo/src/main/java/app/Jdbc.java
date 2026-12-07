package app;

import java.sql.Connection;
import java.sql.Statement;

/** S06: a real java.sql.Statement sink keeps its dynamic argument classified. */
public class Jdbc {
  void query(Connection connection, String input) throws Exception {
    Statement statement = connection.createStatement();
    statement.executeQuery("SELECT * FROM users WHERE name='" + input + "'");
  }
}
