.PHONY: pdf figures overleaf clean

figures:
	python3 generate_figures.py

pdf: figures
	pdflatex -interaction=nonstopmode main.tex
	bibtex main
	pdflatex -interaction=nonstopmode main.tex
	pdflatex -interaction=nonstopmode main.tex

overleaf: figures
	rm -f cloaktrace_ai_ieee_overleaf.zip
	zip -r cloaktrace_ai_ieee_overleaf.zip main.tex references.bib figures/*.pdf

clean:
	rm -f main.aux main.bbl main.blg main.log main.out main.pdf main.toc
