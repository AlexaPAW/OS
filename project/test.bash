
#!/bin/bash

PROXY="http://127.0.0.1:80"

echo "Starting clients..."

# & в конце - не дожидаясь завершения запроса следующий запуск
#  example.com
for i in {1..5}; do
    echo "Starting example client $i"
    curl -sS -x "$PROXY" -o /dev/null http://example.com/ &
done

# wikipedia;
for i in {1..5}; do
    echo "Starting Wikipedia client $i"
    curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Main_Page &
done

for i in {1..5}; do
    echo "Starting Wikipedia client $i"
    curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Schwerin_Castle &
done

for i in {1..5}; do
    echo "Starting Wikipedia client $i"
    curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Amore_non_soffre_opposizioni &
done

for i in {1..5}; do
    echo "Starting Wikipedia client $i"
    curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Response_time_compensatione &
done

     curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Joseph_S._Clark%27s_and_Robert_F._Kennedy%27s_tour_of_the_Mississippi_Delta &
      curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Eta_Amader_Golpo &
       curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Franz_Felix_Adalbert_Kuhn &
        curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Mycterophora_longipalpata &
         curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Bruno_Perone &
          curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/In_Vitro_Cellular_%26_Developmental_Biology &
           curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/George_Edward_Cruickshank &
            curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Zdravko_Zdravkov &
             curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/Ingraham_Hill &
              curl -sS -x "$PROXY" -o /dev/null http://en.wikipedia.org/wiki/First_Dragoon_Expedition &

#  опять example.com
for i in {1..5}; do
    echo "Starting example client $i"
    curl -sS -x "$PROXY" -o /dev/null "http://example.com/#${i}" &
done

wait

echo "All clients finished"
