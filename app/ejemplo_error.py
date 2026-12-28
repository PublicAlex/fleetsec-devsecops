"""EJEMPLO A PROPOSITO: SQL armado con texto. El pipeline debe bloquearlo. No unir ni importar."""


def buscar(conexion, placa):
    return conexion.execute(f"SELECT id FROM vehicles WHERE plate = '{placa}'").fetchall()
